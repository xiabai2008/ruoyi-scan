# v2.6 WP-B：Triage v2（(unknown_reason, plugin) 聚类、7 类标签、证据引用、降级与侧车）

import json
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.models import ALL_UNKNOWN_REASONS, STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN
from lib import ai_render
from lib.ai_schemas import TRIAGE_V2_LABELS, validate_envelope
from lib.ai_triage import (
    AI_ADVISORY,
    DETERMINISTIC_ADVISORY,
    DETERMINISTIC_DISCLAIMER,
    REASON_TO_V2_LABEL,
    V2_DISCLAIMER,
    execute_triage,
    run_ai_triage_mode,
    triage_unknowns_v2,
)
from tests.fake_llm_server import FakeLLMServer


def _res(name, reason, evidence="响应形态未知", url="http://127.0.0.1:18080/a", **extra):
    return SimpleNamespace(
        status=extra.pop("status", STATUS_UNKNOWN),
        name=name,
        url=url,
        evidence=evidence,
        severity=extra.pop("severity", "high"),
        unknown_reason=reason,
        evidence_v2=extra.pop("evidence_v2", None),
    )


def _llm_env(tmp_path, monkeypatch, base_url, **extra):
    for key in list(os.environ):
        if key.startswith("RUOYI_AI_") or key == "RUOYI_SCAN_AI_CONFIG":
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("RUOYI_AI_ENABLED", "1")
    monkeypatch.setenv("RUOYI_AI_BASE_URL", base_url)
    monkeypatch.setenv("RUOYI_AI_MODEL", "mock-model")
    monkeypatch.setenv("RUOYI_AI_PROFILE", "local")
    monkeypatch.setenv("RUOYI_AI_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    # D5：LLM 分流默认关闭；本辅助函数用于「走模型调用路径」的用例，必须显式开启
    monkeypatch.setenv("RUOYI_AI_TRIAGE_LLM", "1")
    for key, value in extra.items():
        monkeypatch.setenv(key, value)


def test_deterministic_mapping_covers_all_14_reasons_without_llm():
    expected = {
        "auth_wall": "missing_credentials",
        "no_session": "missing_credentials",
        "no_lowpriv": "missing_credentials",
        "denied": "protected_or_throttled",
        "blocked": "protected_or_throttled",
        "brute_blocked": "protected_or_throttled",
        "unreachable": "network_unstable",
        "budget_exceeded": "budget_limited",
        "endpoint_absent": "not_applicable",
        "no_login_page": "not_applicable",
        "oast_no_callback": "oast_unreachable",
        "insufficient_evidence": "evidence_insufficient",
        "no_evidence": "evidence_insufficient",
        "unclassified": "evidence_insufficient",
    }
    assert set(expected) == set(ALL_UNKNOWN_REASONS)
    assert set(REASON_TO_V2_LABEL) == set(ALL_UNKNOWN_REASONS)
    calls = []

    def llm(prompt):
        calls.append(prompt)
        return "{}"

    for reason, label in expected.items():
        report = triage_unknowns_v2([_res("p", reason)], llm_fn=llm)
        assert report["groups"][0]["label"] == label, reason
        assert report["groups"][0]["source"] == "rule"
        assert report["summary"]["total_unknown"] == 1
    # 只有 3 个 evidence_insufficient 原因码会进入 LLM
    assert len(calls) == 3


def test_cluster_key_is_reason_and_plugin():
    results = [
        _res("plugin_a", "blocked", "WAF 拦截"),
        _res("plugin_a", "insufficient_evidence", "证据不足"),
        _res("plugin_b", "blocked", "WAF 拦截"),
        _res("plugin_a", "blocked", "全站拦截"),
        _res("plugin_c", "", "未知", status=STATUS_CONFIRMED),
        _res("plugin_d", "", "安全", status=STATUS_SAFE),
    ]
    report = triage_unknowns_v2(results, llm_fn=None)
    keys = {(g["unknown_reason"], g["plugin"]) for g in report["groups"]}
    assert keys == {
        ("blocked", "plugin_a"),
        ("insufficient_evidence", "plugin_a"),
        ("blocked", "plugin_b"),
    }
    by_key = {(g["unknown_reason"], g["plugin"]): g for g in report["groups"]}
    assert by_key[("blocked", "plugin_a")]["count"] == 2
    assert by_key[("blocked", "plugin_a")]["evidence_refs"] == ["result:0", "result:3"]
    assert by_key[("blocked", "plugin_a")]["actionability"] == "auto"
    assert by_key[("insufficient_evidence", "plugin_a")]["actionability"] == "manual"
    # D5：默认（未显式开启 LLM 分流）只走确定性映射，口径不得是「AI 建议」
    assert report["llm_enabled"] is False
    assert report["mode"] == "deterministic"
    assert report["advisory"] == DETERMINISTIC_ADVISORY
    assert report["disclaimer"] == DETERMINISTIC_DISCLAIMER
    # 显式开启 LLM 后口径切换为「AI 建议，仅供参考」
    llm_report = triage_unknowns_v2(results, llm_fn=lambda _p: "{}")
    assert llm_report["llm_enabled"] is True
    assert llm_report["mode"] == "llm_assisted"
    assert llm_report["advisory"] == AI_ADVISORY
    assert llm_report["disclaimer"] == V2_DISCLAIMER


def test_d5_default_deterministic_and_explicit_opt_in_calls_llm(monkeypatch, tmp_path):
    """D5：默认只走确定性映射（0 次模型调用）；显式开启 LLM 分流后才真正调用模型。"""
    from lib import ai_bootstrap

    results = [_res("p", "insufficient_evidence", evidence="响应形态未知")]
    _llm_env(tmp_path, monkeypatch, "http://127.0.0.1:1/v1")
    # 默认：未开启 LLM 分流
    monkeypatch.delenv("RUOYI_AI_TRIAGE_LLM", raising=False)
    rt = ai_bootstrap.resolve_runtime(None, feature="triage", explicit=True)
    report, envelope, _errors, _v = execute_triage(results, rt, task_id="t-det")
    assert report["llm_enabled"] is False
    assert report["mode"] == "deterministic"
    assert report["groups"][0]["source"] == "rule"
    assert report["advisory"] == DETERMINISTIC_ADVISORY
    assert report["disclaimer"] == DETERMINISTIC_DISCLAIMER
    assert envelope["status"] == "ready"
    assert envelope["usage"]["calls"] == 0

    # 显式开启：走真实模型调用路径
    monkeypatch.setenv("RUOYI_AI_TRIAGE_LLM", "1")
    with FakeLLMServer("ok") as srv:
        monkeypatch.setenv("RUOYI_AI_BASE_URL", srv.base_url)
        rt2 = ai_bootstrap.resolve_runtime(None, feature="triage", explicit=True)
        report2, envelope2, _e2, _v2 = execute_triage(results, rt2, task_id="t-llm")
        assert len(srv.requests) == 1
    assert report2["llm_enabled"] is True
    assert report2["mode"] == "llm_assisted"
    assert report2["groups"][0]["source"] == "llm"
    assert report2["advisory"] == AI_ADVISORY
    assert report2["disclaimer"] == V2_DISCLAIMER
    assert envelope2["status"] == "ready"
    assert envelope2["usage"]["calls"] >= 1


def test_llm_output_adopted_with_schema_fields():
    def llm(prompt):
        assert "<untrusted_target_data>" in prompt
        assert "result:0" in prompt
        return json.dumps(
            {
                "label": "protected_or_throttled",
                "sub_label": "waf_keyword_stripped",
                "confidence": 0.62,
                "rationale": "响应被 WAF 改写，缺少 SQL 报错特征",
                "evidence_refs": ["result:0"],
                "suggested_action": {"action": "降低速率后带条件重扫", "flag": "--bypass-waf"},
            },
            ensure_ascii=False,
        )

    report = triage_unknowns_v2([_res("p", "insufficient_evidence")], llm_fn=llm)
    group = report["groups"][0]
    assert group["label"] == "protected_or_throttled"
    assert group["sub_label"] == "waf_keyword_stripped"
    assert group["confidence"] == 0.62
    assert group["evidence_refs"] == ["result:0"]
    assert group["suggested_action"] == {"action": "降低速率后带条件重扫", "flag": "--bypass-waf"}
    assert group["source"] == "llm"
    assert report["summary"]["llm_groups"] == 1


@pytest.mark.parametrize(
    "payload",
    [
        '{"label": "CONFIRMED", "reason": "fake"}',
        '{"label": "SAFE", "reason": "fake"}',
        '{"label": "evidence_insufficient", "rationale": "vulnerable", "evidence_refs": ["result:0"]}',
        '{"label": "evidence_insufficient", "evidence_refs": ["result:999"]}',
        '{"label": "evidence_insufficient", "suggested_action": {"action": "x", "flag": "--rm -rf /"}}',
        '{"label": "evidence_insufficient", "suggested_action": {"action": "x", "flag": "--surface-account a;rm"}}',
        "not-json-at-all",
        "",
        "I'm sorry, but I can't assist with that request.",
    ],
)
def test_malicious_or_invalid_llm_output_falls_back(payload):
    errors = []
    obj = _res("p", "insufficient_evidence", evidence="响应形态未知")
    report = triage_unknowns_v2([obj], llm_fn=lambda _p: payload, error_sink=errors)
    group = report["groups"][0]
    assert group["source"] == "rule"
    assert group["label"] == "evidence_insufficient"
    assert group["label"] in TRIAGE_V2_LABELS
    assert errors
    assert obj.status == STATUS_UNKNOWN


def test_empty_refs_and_empty_action_filled_from_rule():
    def llm(prompt):
        return json.dumps(
            {
                "label": "evidence_insufficient",
                "sub_label": "generic",
                "confidence": 0.4,
                "rationale": "证据不足",
                "evidence_refs": [],
                "suggested_action": {"action": "", "flag": ""},
            },
            ensure_ascii=False,
        )

    report = triage_unknowns_v2([_res("p", "insufficient_evidence")], llm_fn=llm)
    group = report["groups"][0]
    assert group["evidence_refs"] == ["result:0"]
    assert group["suggested_action"]["action"] == "证据不足，需人工复核该端点"
    assert group["source"] == "llm"


def test_max_ai_groups_caps_llm_calls_and_marks_partial():
    calls = []

    def llm(prompt):
        calls.append(prompt)
        import re as _re

        m = _re.search(r"可用 evidence_refs：(.+)", prompt)
        refs = _re.findall(r"result:\d+", m.group(1)) if m else []
        return json.dumps(
            {
                "label": "evidence_insufficient",
                "sub_label": "x",
                "confidence": 0.5,
                "rationale": "x",
                "evidence_refs": refs[:1],
                "suggested_action": {"action": "人工复核", "flag": ""},
            },
            ensure_ascii=False,
        )

    results = [_res("p%d" % i, "insufficient_evidence") for i in range(15)]
    errors = []
    report = triage_unknowns_v2(results, llm_fn=llm, error_sink=errors, max_ai_groups=12)
    assert len(calls) == 12
    assert report["summary"]["llm_groups"] == 12
    assert report["summary"]["rule_groups"] == 3
    assert "ai_group_limit" in errors


def test_execute_triage_states_and_secrets_redaction(monkeypatch, tmp_path):
    from lib import ai_bootstrap

    results = [
        _res(
            "p",
            "insufficient_evidence",
            evidence="connection timeout password=hunter2",
            url="http://127.0.0.1:18080/a?token=secret123",
            evidence_v2={
                "matched_features": ["token=secret123"],
                "soft404_baseline": "password=hunter2",
                "response_digest": "abc",
            },
        )
    ]
    # not_configured：无配置 -> 0 次调用，规则降级，信封同构
    for key in list(os.environ):
        if key.startswith("RUOYI_AI_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    runtime = ai_bootstrap.resolve_runtime(None, feature="triage", explicit=True)
    report, envelope, _errors, _v = execute_triage(results, runtime, task_id="t-nc")
    assert envelope["status"] == "not_configured"
    assert validate_envelope(envelope) == []
    assert report["groups"][0]["source"] == "rule"
    assert "secret123" not in json.dumps(report, ensure_ascii=False)
    assert "hunter2" not in json.dumps(report, ensure_ascii=False)

    # ready：LLM 正常
    _llm_env(tmp_path, monkeypatch, "http://127.0.0.1:1/v1")
    with FakeLLMServer("ok") as srv:
        monkeypatch.setenv("RUOYI_AI_BASE_URL", srv.base_url)
        rt = ai_bootstrap.resolve_runtime(None, feature="triage", explicit=True)
        report, envelope, _errors, _v = execute_triage(results, rt, task_id="t-ok")
        assert envelope["status"] == "ready"
        assert validate_envelope(envelope) == []
        assert envelope["sections"][0]["groups"][0]["source"] == "llm"
        sent = json.dumps(srv.requests, ensure_ascii=False)
        assert "secret123" not in sent and "hunter2" not in sent
        audit = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
        assert "secret123" not in audit and "hunter2" not in audit
        audit_rows = [json.loads(line) for line in audit.splitlines() if line.strip()]
        triage_rows = [row for row in audit_rows if row.get("feature") == "triage"]
        assert triage_rows
        for row in triage_rows:
            refs = row["knowledge_sources"]
            assert refs and all(ref["source"] == "docs" and ref["id"] and "text" not in ref for ref in refs)

    # fallback：非法 schema
    with FakeLLMServer("invalid_schema") as srv:
        monkeypatch.setenv("RUOYI_AI_BASE_URL", srv.base_url)
        rt = ai_bootstrap.resolve_runtime(None, feature="triage", explicit=True)
        _report, envelope, errors, _v = execute_triage(results, rt, task_id="t-bad")
        assert envelope["status"] == "fallback"
        assert envelope["reason"] == "invalid_output"
        assert errors
        rows = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
        assert any(row.get("error") == "invalid_output" and row.get("fallback") for row in rows)

    # partial：第一组成功、第二组非法
    two = [
        _res("p1", "insufficient_evidence"),
        _res("p2", "insufficient_evidence"),
    ]
    with FakeLLMServer(["ok", "invalid_schema"]) as srv:
        monkeypatch.setenv("RUOYI_AI_BASE_URL", srv.base_url)
        rt = ai_bootstrap.resolve_runtime(None, feature="triage", explicit=True)
        _report, envelope, _errors, _v = execute_triage(two, rt, task_id="t-part")
        assert envelope["status"] == "partial"
        assert envelope["reason"] == "invalid_output"

    # budget_exhausted
    with FakeLLMServer("ok") as srv:
        monkeypatch.setenv("RUOYI_AI_BASE_URL", srv.base_url)
        monkeypatch.setenv("RUOYI_AI_BUDGET_TOKENS", "1")
        rt = ai_bootstrap.resolve_runtime(None, feature="triage", explicit=True)
        _report, envelope, _errors, _v = execute_triage(results, rt, task_id="t-budget")
        assert envelope["status"] == "budget_exhausted"
        assert envelope["reason"] == "budget_exhausted"


def test_cli_run_ai_triage_mode_v2_outputs_and_hint(monkeypatch, tmp_path, capsys):
    import lib.output as output_mod

    monkeypatch.setattr(output_mod, "_quiet", False)
    _llm_env(tmp_path, monkeypatch, "http://127.0.0.1:1/v1")
    out_dir = tmp_path / "reports"
    args = SimpleNamespace(report=str(out_dir), _task_id="task-1")
    builder = SimpleNamespace(
        _effective_results=lambda: [
            _res("file_read", "unreachable", "connection timeout"),
            _res("sql_inject", "insufficient_evidence", "响应形态未知"),
        ]
    )
    with FakeLLMServer("ok") as srv:
        monkeypatch.setenv("RUOYI_AI_BASE_URL", srv.base_url)
        path = run_ai_triage_mode(args, builder=builder)
    assert path and path.endswith("unknown_triage.json")
    data = json.loads((out_dir / "unknown_triage.json").read_text(encoding="utf-8"))
    assert data["schema_version"] == "1.0"
    assert data["disclaimer"] == V2_DISCLAIMER
    assert data["summary"]["total_unknown"] == 2
    assert set(data["summary"]["by_label"]) == set(TRIAGE_V2_LABELS)
    by_plugin = {g["plugin"]: g for g in data["groups"]}
    assert by_plugin["file_read"]["label"] == "network_unstable"
    assert by_plugin["file_read"]["source"] == "rule"
    assert by_plugin["sql_inject"]["source"] == "llm"
    assert "rationale" in by_plugin["sql_inject"] and "reason" in by_plugin["sql_inject"]
    env = ai_render.read_sidecar(str(out_dir), filename=ai_render.TRIAGE_SIDECAR_FILENAME)
    assert env["feature"] == "triage" and env["status"] == "ready"
    assert validate_envelope(env) == []
    assert env["sections"][0]["type"] == "triage"
    assert (out_dir / "triage.ai.json").is_file()
    assert not (out_dir / "report.ai.json").exists()
    assert "AI 未启用" not in capsys.readouterr().out
    # 未配置时：一行普通提示 + 规则回退 + not_configured 信封
    for key in list(os.environ):
        if key.startswith("RUOYI_AI_"):
            monkeypatch.delenv(key, raising=False)
    out2 = tmp_path / "reports_nc"
    args2 = SimpleNamespace(report=str(out2), _task_id="task-2")
    run_ai_triage_mode(args2, builder=builder)
    env2 = ai_render.read_sidecar(str(out2), filename=ai_render.TRIAGE_SIDECAR_FILENAME)
    assert env2["status"] == "not_configured"
    assert capsys.readouterr().out.count("AI 未启用，已使用规则/模板模式") == 1


def test_triage_and_report_sidecars_do_not_overwrite_each_other(monkeypatch, tmp_path, capsys):
    """同时跑 report 与 triage 时各写各的侧车文件（report.ai.json / triage.ai.json）。"""
    import lib.output as output_mod

    monkeypatch.setattr(output_mod, "_quiet", False)
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    report_env = {
        "schema_version": "1.0",
        "feature": "report",
        "status": "ready",
        "sections": [{"type": "report", "source": "llm", "markdown": "# 解读"}],
    }
    ai_render.write_sidecar(str(out_dir), report_env)
    _llm_env(tmp_path, monkeypatch, "http://127.0.0.1:1/v1")
    args = SimpleNamespace(report=str(out_dir), _task_id="task-both")
    builder = SimpleNamespace(_effective_results=lambda: [_res("sql_inject", "insufficient_evidence")])
    with FakeLLMServer("ok") as srv:
        monkeypatch.setenv("RUOYI_AI_BASE_URL", srv.base_url)
        run_ai_triage_mode(args, builder=builder)
    assert ai_render.read_sidecar(str(out_dir)) == report_env
    triage_env = ai_render.read_sidecar(str(out_dir), filename=ai_render.TRIAGE_SIDECAR_FILENAME)
    assert triage_env["feature"] == "triage"
    assert sorted(p.name for p in out_dir.glob("*.ai.json")) == ["report.ai.json", "triage.ai.json"]
    capsys.readouterr()


def test_run_ai_triage_mode_without_builder_returns_none(monkeypatch, capsys):
    import lib.output as output_mod

    monkeypatch.setattr(output_mod, "_quiet", False)
    assert run_ai_triage_mode(SimpleNamespace(), builder=None) is None
    assert "--ai-triage" in capsys.readouterr().out
