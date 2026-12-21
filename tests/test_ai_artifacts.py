# v2.6 WP-I：AI 侧车 AIEnvelope / 独立存储表 / 增强导出隔离 / 核心产物开-关等价

import hashlib
import json
import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN, ScanResult
from core.report import ReportBuilder
from core.storage import Storage
from lib import ai_bootstrap, ai_render
from lib.ai_report import run_ai_report_mode
from lib.ai_schemas import ENVELOPE_KEYS, validate_envelope
from lib.ai_triage import run_ai_triage_mode, triage_unknowns
from tests.fake_llm_server import FakeLLMServer


def _clear_ai_env(monkeypatch, tmp_path):
    for key in list(os.environ):
        if key.startswith("RUOYI_AI_") or key in ("RUOYI_SCAN_AI_CONFIG",):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))


def _cli_args(report_dir, **extra):
    base = dict(
        report=str(report_dir),
        ai_config=None,
        ai_disabled=False,
        ai_verbose=False,
        ai_strict=False,
        ai_provider_profile=None,
        ai_data_level=None,
        ai_budget_tokens=None,
        ai_max_calls=None,
        ai_timeout=None,
        ai_base_url=None,
        ai_model=None,
        ai_cache_dir=None,
        ai_audit_log=None,
        ai_api_key=None,
        ai_triage=True,
        ai_report=None,
        ai_embed=False,
    )
    base.update(extra)
    return SimpleNamespace(**base)


def _results():
    return [
        ScanResult(kind="info", name="file_read", status=STATUS_UNKNOWN, url="http://x/1", evidence="timeout"),
        ScanResult(kind="info", name="sql_inject", status=STATUS_UNKNOWN, url="http://x/2", evidence="unknown"),
        ScanResult(kind="vuln", name="confirmed_one", status=STATUS_CONFIRMED, url="http://x/3", evidence="hit"),
        ScanResult(kind="info", name="safe_one", status=STATUS_SAFE, url="http://x/4", evidence="none"),
    ]


def _report_dict():
    return {
        "target": "http://target/",
        "scan_time": "2026-12-20 10:00:00",
        "risk_distribution": {"high": 1, "medium": 0, "low": 0, "total": 1},
        "vuln_count": 1,
        "fingerprint": {"cms": "ruoyi", "version": "4.7.8", "confidence": 1.0, "matched": []},
        "results": [
            {
                "name": "任意文件读取",
                "severity": "high",
                "status": STATUS_CONFIRMED,
                "url": "http://target/common/download/resource?resource=../../etc/passwd",
                "cve": "",
                "cvss_score": 7.5,
                "compliance": {"等保2.0": "8.1.4"},
                "fix_detail": "升级若依",
                "reproduce": "curl ...",
            },
            {"name": "safe", "severity": "low", "status": STATUS_SAFE, "url": ""},
        ],
    }


class _FakeBuilder:
    def __init__(self, results):
        self._results = results

    def _effective_results(self):
        return list(self._results)


def test_storage_ai_tables_crud(tmp_path):
    storage = Storage(str(tmp_path / "tasks.db"))
    env = ai_render.envelope_from_runtime(
        SimpleNamespace(
            status="ready",
            enabled=True,
            reason=None,
            config=SimpleNamespace(
                provider="openai-compatible", model="m", profile="local", data_level="redacted", warnings=[]
            ),
        ),
        feature="triage",
        task_id="t1",
        prompt_version="triage-v2.0.0",
    )
    assert validate_envelope(env) == []
    storage.save_ai_analysis("t1", "triage", env)
    got = storage.get_ai_analysis("t1", "triage")
    assert got == env
    storage.save_ai_analysis("t1", "report", dict(env, feature="report"))
    assert storage.get_ai_analysis("t1")["feature"] == "report"
    assert len(storage.list_ai_analyses("t1")) == 2
    # 覆盖更新
    env2 = dict(env, status="fallback", reason="network_error")
    storage.save_ai_analysis("t1", "triage", env2)
    assert storage.get_ai_analysis("t1", "triage")["status"] == "fallback"

    storage.save_ai_audit(
        {
            "ts": 123.0,
            "task_id": "t1",
            "feature": "triage",
            "model": "m",
            "prompt_version": "triage-v2.0.0",
            "data_level": "redacted",
            "input_tokens": 10,
            "output_tokens": 5,
            "latency_ms": 42,
            "error": "timeout",
            "fallback": True,
            "status": "fallback",
            "attempts": 1,
        }
    )
    rows = storage.list_ai_audit(task_id="t1", feature="triage")
    assert len(rows) == 1
    assert rows[0]["error"] == "timeout" and rows[0]["fallback"] is True
    # findings 表未被 AI 写入
    assert storage.get_results("t1") == []


def test_storage_ai_tables_migrate_old_db_without_model_columns(tmp_path):
    import sqlite3

    db_path = tmp_path / "old.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "CREATE TABLE ai_analyses (id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL, "
        "feature TEXT NOT NULL, envelope_json TEXT NOT NULL, created_at REAL)"
    )
    conn.execute(
        "INSERT INTO ai_analyses (task_id, feature, envelope_json, created_at) VALUES (?, ?, ?, ?)",
        ("old-task", "triage", json.dumps({"feature": "triage", "status": "ready"}), 1.0),
    )
    conn.commit()
    conn.close()

    storage = Storage(str(db_path))
    cols = {row[1] for row in sqlite3.connect(str(db_path)).execute("PRAGMA table_info(ai_analyses)")}
    assert {"model", "prompt_version"} <= cols
    # 旧数据仍可读取
    assert storage.get_ai_analysis("old-task", "triage")["status"] == "ready"
    # 新写入填充 model/prompt_version
    storage.save_ai_analysis(
        "t1",
        "report",
        {"feature": "report", "model": "m1", "prompt_version": "report-v2.1.0", "status": "ready"},
    )
    conn2 = sqlite3.connect(str(db_path))
    row = conn2.execute(
        "SELECT model, prompt_version FROM ai_analyses WHERE task_id = 't1' AND feature = 'report'"
    ).fetchone()
    conn2.close()
    assert row == ("m1", "report-v2.1.0")
    # 幂等：重复初始化不报错
    Storage(str(db_path))


def test_sidecar_write_read_and_enhanced_export_isolated(tmp_path):
    base_html = tmp_path / "report.html"
    base_html.write_text("<html><body><h1>BASE REPORT</h1></body></html>", encoding="utf-8")
    base_hash = hashlib.sha256(base_html.read_bytes()).hexdigest()
    env = ai_render.envelope_from_runtime(
        SimpleNamespace(
            status="ready",
            enabled=True,
            reason=None,
            config=SimpleNamespace(provider="p", model="m", profile="local", data_level="redacted", warnings=[]),
        ),
        feature="report",
        task_id="t1",
        prompt_version="report-v2.0.0",
        sections=[
            {
                "type": "report",
                "source": "llm",
                "markdown": "# 分析\n<script>alert(1)</script>\n![x](http://evil.example/a.png)\n[link](http://evil.example)",
            }
        ],
    )
    sidecar = ai_render.write_sidecar(str(tmp_path), env)
    assert sidecar.endswith("report.ai.json")
    assert ai_render.read_sidecar(str(tmp_path)) == env
    assert list(json.loads((tmp_path / "report.ai.json").read_text(encoding="utf-8")).keys()) == list(ENVELOPE_KEYS)

    paths = ai_render.export_enhanced_report(str(tmp_path), env)
    assert paths["html"].endswith("report.ai.html")
    assert "pdf" in paths and paths["pdf"].endswith("report.ai.pdf")
    # 基础报告字节不变
    assert hashlib.sha256(base_html.read_bytes()).hexdigest() == base_hash
    enhanced = (tmp_path / "report.ai.html").read_text(encoding="utf-8")
    assert "BASE REPORT" in enhanced
    assert "AI 增强版（AI 生成，仅供参考）" in enhanced
    assert "<script>alert(1)</script>" not in enhanced
    assert "&lt;script&gt;" in enhanced
    assert "evil.example" not in enhanced
    assert "<img" not in enhanced


def test_ai_does_not_change_tristate_or_report_dict():
    results = _results()
    before_statuses = [r.status for r in results]
    builder = ReportBuilder(results=results, target="http://x/", summary={"started_at": "t", "duration": 1.0})
    before_report = json.dumps(builder.to_dict(), ensure_ascii=False, sort_keys=True)

    def fake_llm(prompt):
        # 伪造三态标签：Schema 校验必须拒绝并降级规则
        return '{"label": "CONFIRMED", "reason": "fake"}'

    rep = triage_unknowns(results, llm_fn=fake_llm)
    assert all(
        g["label"] in ("suspected_waf", "network_error", "captcha_or_auth", "needs_manual_review")
        for g in rep["groups"]
    )
    assert [r.status for r in results] == before_statuses
    after_report = json.dumps(builder.to_dict(), ensure_ascii=False, sort_keys=True)
    assert after_report == before_report
    data = builder.to_dict()
    assert "ai_analysis" not in data and "ai_envelope" not in data


def test_cli_triage_v2_sidecar_ready(monkeypatch, tmp_path, capsys):
    _clear_ai_env(monkeypatch, tmp_path)
    with FakeLLMServer("ok") as srv:
        monkeypatch.setenv("RUOYI_AI_ENABLED", "1")
        monkeypatch.setenv("RUOYI_AI_BASE_URL", srv.base_url)
        monkeypatch.setenv("RUOYI_AI_MODEL", "mock-model")
        monkeypatch.setenv("RUOYI_AI_PROFILE", "local")
        monkeypatch.setenv("RUOYI_AI_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
        # D5：LLM 分流默认关闭；本用例断言的是「真的调了模型」，必须显式开启
        monkeypatch.setenv("RUOYI_AI_TRIAGE_LLM", "1")
        out_dir = tmp_path / "reports"
        args = _cli_args(out_dir)
        builder = _FakeBuilder(_results())
        path = run_ai_triage_mode(args, builder=builder)
        assert path and path.endswith("unknown_triage.json")
        env = ai_render.read_sidecar(str(out_dir), filename=ai_render.TRIAGE_SIDECAR_FILENAME)
        assert env is not None
        assert env["feature"] == "triage"
        assert env["status"] == "ready"
        assert validate_envelope(env) == []
        assert all(g["label"] == "evidence_insufficient" for g in env["sections"][0]["groups"])
        assert all(g["unknown_reason"] == "" for g in env["sections"][0]["groups"])
        assert env["usage"]["calls"] >= 1
        # 发往 LLM 的 payload 已脱敏/包装
        sent = json.dumps(srv.requests[0]["json"], ensure_ascii=False)
        assert "<untrusted_target_data>" in sent
        assert "AI 未启用" not in capsys.readouterr().out


def test_cli_triage_fallback_refusal_and_not_configured(monkeypatch, tmp_path, capsys):
    _clear_ai_env(monkeypatch, tmp_path)
    with FakeLLMServer("refusal") as srv:
        monkeypatch.setenv("RUOYI_AI_ENABLED", "1")
        monkeypatch.setenv("RUOYI_AI_BASE_URL", srv.base_url)
        monkeypatch.setenv("RUOYI_AI_MODEL", "mock-model")
        monkeypatch.setenv("RUOYI_AI_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
        # D5：拒答降级只在真的调了模型时才可能出现，必须显式开启 LLM 分流
        monkeypatch.setenv("RUOYI_AI_TRIAGE_LLM", "1")
        out_dir = tmp_path / "refusal"
        args = _cli_args(out_dir)
        run_ai_triage_mode(args, builder=_FakeBuilder(_results()))
        env = ai_render.read_sidecar(str(out_dir), filename=ai_render.TRIAGE_SIDECAR_FILENAME)
        assert env["status"] == "fallback"
        assert env["reason"] == "refused"
        assert (out_dir / "unknown_triage.json").is_file()

    _clear_ai_env(monkeypatch, tmp_path)
    import lib.output as output_mod

    monkeypatch.setattr(output_mod, "_quiet", False)
    out2 = tmp_path / "unconfigured"
    args2 = _cli_args(out2)
    run_ai_triage_mode(args2, builder=_FakeBuilder(_results()))
    env2 = ai_render.read_sidecar(str(out2), filename=ai_render.TRIAGE_SIDECAR_FILENAME)
    assert env2["status"] == "not_configured"
    assert env2["reason"] == "not_configured"
    captured = capsys.readouterr().out
    assert captured.count("AI 未启用，已使用规则/模板模式") == 1
    assert (out2 / "unknown_triage.json").is_file()


def test_cli_report_v2_gateway_sidecar_and_fallback(monkeypatch, tmp_path):
    _clear_ai_env(monkeypatch, tmp_path)
    with FakeLLMServer("ok") as srv:
        monkeypatch.setenv("RUOYI_AI_ENABLED", "1")
        monkeypatch.setenv("RUOYI_AI_BASE_URL", srv.base_url)
        monkeypatch.setenv("RUOYI_AI_MODEL", "mock-model")
        monkeypatch.setenv("RUOYI_AI_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
        out_dir = tmp_path / "ready"
        args = _cli_args(out_dir, ai_report="zh")
        runtime = ai_bootstrap.resolve_runtime(args, feature="report", explicit=True)
        assert runtime.status == "ready"
        holder = {}
        md_path = run_ai_report_mode(
            str(out_dir), _report_dict(), "zh", args=args, runtime=runtime, task_id="t1", envelope_out=holder
        )
        assert md_path.endswith("report.analysis.zh.md")
        assert "Mock AI 分析" in open(md_path, encoding="utf-8").read()
        env = ai_render.read_sidecar(str(out_dir))
        assert env["status"] == "ready" and env["feature"] == "report"
        assert env["sections"][0]["source"] == "llm"
        assert validate_envelope(env) == []
        sent = json.dumps(srv.requests[0]["json"], ensure_ascii=False)
        assert "<untrusted_target_data>" in sent

    with FakeLLMServer("invalid_json") as srv2:
        monkeypatch.setenv("RUOYI_AI_BASE_URL", srv2.base_url)
        out_dir2 = tmp_path / "fallback"
        args2 = _cli_args(out_dir2, ai_report="zh")
        runtime2 = ai_bootstrap.resolve_runtime(args2, feature="report", explicit=True)
        run_ai_report_mode(str(out_dir2), _report_dict(), "zh", args=args2, runtime=runtime2, task_id="t2")
        env2 = ai_render.read_sidecar(str(out_dir2))
        assert env2["status"] == "fallback"
        assert env2["reason"] == "invalid_output"
        assert env2["sections"][0]["source"] == "template"
        md = (out_dir2 / "report.analysis.zh.md").read_text(encoding="utf-8")
        assert "模板模式" in md


def test_prompt_redacts_secrets_in_gateway_payload(monkeypatch, tmp_path):
    _clear_ai_env(monkeypatch, tmp_path)
    with FakeLLMServer("ok") as srv:
        monkeypatch.setenv("RUOYI_AI_ENABLED", "1")
        monkeypatch.setenv("RUOYI_AI_BASE_URL", srv.base_url)
        monkeypatch.setenv("RUOYI_AI_MODEL", "mock-model")
        monkeypatch.setenv("RUOYI_AI_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
        secret_report = _report_dict()
        secret_report["results"][0]["fix_detail"] = "Cookie: JSESSIONID=supersecret123 password=hunter2"
        out_dir = tmp_path / "redact"
        args = _cli_args(out_dir, ai_report="zh")
        runtime = ai_bootstrap.resolve_runtime(args, feature="report", explicit=True)
        run_ai_report_mode(str(out_dir), secret_report, "zh", args=args, runtime=runtime, task_id="t3")
        sent = json.dumps(srv.requests[0]["json"], ensure_ascii=False)
        assert "supersecret123" not in sent
        assert "hunter2" not in sent
        audit = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
        assert "supersecret123" not in audit
        assert "hunter2" not in audit
