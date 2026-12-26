# v2.7 四个已知小尾巴的回归测试：
#   1. 重跑 --ai-setup 重置 features.triage_llm / 丢 profile 的 api_key_env
#   2. 同一次运行内 report.ai.json 被其他功能侧车覆盖
#   3. 知识库来源 ID 未写入 ai_audit（SQLite 表缺失/旧库迁移）
#   4. 思考型模型 output token 低估 + 预算预检未预留输出（可能多放一个响应）

import json
import os
import sqlite3
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cli.reporting import _run_report_postprocess
from common.models import STATUS_UNKNOWN, ScanResult
from core.storage import Storage
from lib import ai_bootstrap, ai_render, ai_setup
from lib.ai_config import resolve_ai_config
from lib.ai_gateway import AIGateway, GatewayConfig
from lib.ai_triage import execute_triage
from main import build_parser
from tests.fake_llm_server import FakeLLMServer


def _isolate(monkeypatch, tmp_path):
    for key in list(os.environ):
        if key.startswith("RUOYI_AI_") or key == "RUOYI_SCAN_AI_CONFIG":
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    return tmp_path / ".ruoyi-scan" / "ai.json"


def _parse(argv):
    return build_parser().parse_args(argv)


def _gateway(base_url, tmp_path, **kw):
    cfg = GatewayConfig(
        base_url=base_url,
        model="mock-model",
        timeout_sec=kw.pop("timeout_sec", 2.0),
        connect_timeout_sec=kw.pop("connect_timeout_sec", 0.5),
        deadline_sec=kw.pop("deadline_sec", 8.0),
        audit_log=str(tmp_path / "ai_audit.jsonl"),
        **kw,
    )
    return AIGateway(cfg)


# ── 尾巴 1：--ai-setup 重跑幂等 ─────────────────────────────────────────


def test_rerun_setup_preserves_triage_llm_and_profile_key_env(monkeypatch, tmp_path):
    cfg_path = _isolate(monkeypatch, tmp_path)
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "enabled": True,
                "profile": "local",
                "profiles": {
                    "local": {
                        "base_url": "http://127.0.0.1:8000/v1",
                        "model": "old-model",
                        "api_key_env": "CUSTOM_AI_KEY",
                    },
                    "strong": {"base_url": "http://127.0.0.1:9000/v1", "model": "strong-model"},
                },
                "features": {"triage": False, "triage_llm": True, "orchestrator": True},
            }
        ),
        encoding="utf-8",
    )
    args = _parse(["--ai-setup", "--preset", "ollama", "--model", "qwen2.5:7b", "--non-interactive"])
    assert ai_setup.run_ai_setup_mode(args) == 0
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert data["features"]["triage_llm"] is True
    assert data["features"]["orchestrator"] is True
    assert data["features"]["triage"] is False  # 用户显式关闭的功能不被 setup 重新打开
    assert data["features"]["report"] is True
    assert data["profiles"]["local"]["api_key_env"] == "CUSTOM_AI_KEY"
    assert data["profiles"]["local"]["base_url"] == "http://127.0.0.1:11434/v1"
    assert data["profiles"]["strong"]["model"] == "strong-model"
    # 重复执行仍幂等
    first = cfg_path.read_text(encoding="utf-8")
    assert ai_setup.run_ai_setup_mode(args) == 0
    assert cfg_path.read_text(encoding="utf-8") == first
    cfg = resolve_ai_config(None, dict(os.environ), cwd=str(tmp_path), home=str(tmp_path))
    assert cfg.features["triage_llm"] is True
    assert cfg.profiles["local"]["api_key_env"] == "CUSTOM_AI_KEY"


def test_rerun_setup_explicit_key_source_replaces_old_reference(monkeypatch, tmp_path):
    cfg_path = _isolate(monkeypatch, tmp_path)
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "enabled": True,
                "profile": "fast",
                "profiles": {
                    "fast": {
                        "base_url": "https://old.example.com/v1",
                        "model": "old",
                        "api_key_file": "/tmp/old.key",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("RUOYI_AI_API_KEY", "env-secret-not-written")
    args = _parse(
        [
            "--ai-setup",
            "--preset",
            "openai-compatible",
            "--base-url",
            "https://api.example.com/v1",
            "--model",
            "cloud-model",
            "--from-env",
            "--non-interactive",
        ]
    )
    assert ai_setup.run_ai_setup_mode(args) == 0
    text = cfg_path.read_text(encoding="utf-8")
    assert "env-secret-not-written" not in text
    data = json.loads(text)
    assert data["profiles"]["fast"]["api_key_env"] == "RUOYI_AI_API_KEY"
    assert "api_key_file" not in data["profiles"]["fast"]


# ── 尾巴 2：同一次运行内 report.ai.json 不被覆盖 ────────────────────────


def _report_dict():
    return {
        "target": "http://target/",
        "scan_time": "2026-12-26 10:00:00",
        "risk_distribution": {"high": 1, "medium": 0, "low": 0, "total": 1},
        "vuln_count": 1,
        "fingerprint": {"cms": "ruoyi", "version": "4.7.8", "confidence": 1.0, "matched": []},
        "results": [
            {
                "name": "任意文件读取",
                "severity": "high",
                "status": "CONFIRMED",
                "url": "http://target/common/download/resource?resource=../../etc/passwd",
                "cve": "",
                "cvss_score": 7.5,
                "compliance": {"等保2.0": "8.1.4"},
                "fix_detail": "升级若依",
                "reproduce": "curl ...",
            }
        ],
    }


class _CombinedBuilder:
    """同时提供报告字典与有效结果，供 report + triage 同一后处理运行。"""

    def to_dict(self):
        return _report_dict()

    def _effective_results(self):
        return [
            SimpleNamespace(
                status=STATUS_UNKNOWN,
                name="sql_inject",
                url="http://target/system/role/list",
                evidence="响应形态未知",
                severity="high",
                unknown_reason="insufficient_evidence",
                evidence_v2=None,
            )
        ]


def _postprocess_args(out_dir, **extra):
    base = dict(
        report=str(out_dir),
        report_template=None,
        remediation=None,
        ai_triage=False,
        ai_triage_llm=False,
        save_baseline=False,
        diff=None,
        notify=None,
        ai_report=None,
        ai_embed=False,
        ai_strict=False,
        ai_config=None,
        ai_disabled=False,
        ai_verbose=False,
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
        _task_id="t-same-run",
    )
    base.update(extra)
    return SimpleNamespace(**base)


def test_same_run_triage_and_report_sidecars_do_not_overwrite_each_other(monkeypatch, tmp_path, capsys):
    _isolate(monkeypatch, tmp_path)
    import lib.output as output_mod

    monkeypatch.setattr(output_mod, "_quiet", False)
    out_dir = tmp_path / "reports"
    with FakeLLMServer("ok") as srv:
        monkeypatch.setenv("RUOYI_AI_ENABLED", "1")
        monkeypatch.setenv("RUOYI_AI_BASE_URL", srv.base_url)
        monkeypatch.setenv("RUOYI_AI_MODEL", "mock-model")
        monkeypatch.setenv("RUOYI_AI_PROFILE", "local")
        monkeypatch.setenv("RUOYI_AI_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
        monkeypatch.setenv("RUOYI_AI_TRIAGE_LLM", "1")
        args = _postprocess_args(out_dir, ai_triage=True, ai_triage_llm=True, ai_report="zh", ai_embed=True)
        _run_report_postprocess(args, _CombinedBuilder())
        capsys.readouterr()
    report_env = ai_render.read_sidecar(str(out_dir))
    triage_env = ai_render.read_sidecar(str(out_dir), filename=ai_render.TRIAGE_SIDECAR_FILENAME)
    assert report_env is not None and report_env["feature"] == "report" and report_env["status"] == "ready"
    assert triage_env is not None and triage_env["feature"] == "triage" and triage_env["status"] == "ready"
    assert (out_dir / "report.analysis.zh.md").is_file()
    assert (out_dir / "unknown_triage.json").is_file()
    assert (out_dir / "report.ai.html").is_file()
    assert sorted(p.name for p in out_dir.glob("*.ai.json")) == ["report.ai.json", "triage.ai.json"]


def test_unknown_feature_sidecar_never_overwrites_report_sidecar(tmp_path):
    report_env = {"schema_version": 1, "feature": "report", "status": "ready", "sections": []}
    ai_render.write_sidecar(str(tmp_path), report_env)
    other_env = {"feature": "future_feature", "status": "ready", "sections": []}
    other_path = ai_render.write_sidecar(str(tmp_path), other_env)
    assert other_path.endswith("future_feature.ai.json")
    assert ai_render.read_sidecar(str(tmp_path)) == report_env
    assert ai_render.sidecar_filename_for({"feature": "rescan_plan"}) == "rescan_plan.ai.json"
    assert ai_render.sidecar_filename_for({"feature": "triage"}) == "triage.ai.json"


# ── 尾巴 3：知识库来源 ID 写入 ai_audit（SQLite） ───────────────────────


def test_ai_audit_sqlite_persists_knowledge_sources_and_migrates_old_db(tmp_path):
    db = tmp_path / "tasks.db"
    conn = sqlite3.connect(str(db))
    conn.execute(
        """
        CREATE TABLE ai_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL, task_id TEXT, feature TEXT, provider TEXT, profile TEXT,
            model TEXT, prompt_version TEXT, data_level TEXT,
            input_tokens INTEGER DEFAULT 0, output_tokens INTEGER DEFAULT 0,
            latency_ms INTEGER DEFAULT 0, cache_hit INTEGER DEFAULT 0,
            error TEXT DEFAULT '', refusal INTEGER DEFAULT 0, fallback INTEGER DEFAULT 0,
            status TEXT DEFAULT '', http_status INTEGER, attempts INTEGER DEFAULT 0
        )
        """
    )
    conn.execute(
        "INSERT INTO ai_audit (ts, task_id, feature, model, status) VALUES (1.0, 'old-task', 'triage', 'm', 'ready')"
    )
    conn.commit()
    conn.close()

    storage = Storage(str(db))
    old_rows = storage.list_ai_audit(task_id="old-task")
    assert len(old_rows) == 1 and old_rows[0]["knowledge_sources"] == []

    refs = [
        {"id": "docs:CONCEPTS.md:3:0", "source": "docs", "title": "判定纪律", "score": 1.23},
        {"id": "plugin:plugins.ruoyi.x.Foo", "source": "plugin", "title": "任意文件读取", "score": 0.98},
    ]
    storage.save_ai_audit(
        {
            "ts": 2.0,
            "task_id": "new-task",
            "feature": "triage",
            "provider": "openai-compatible",
            "profile": "local",
            "model": "m",
            "prompt_version": "triage-v2.2.0",
            "data_level": "redacted",
            "input_tokens": 100,
            "output_tokens": 20,
            "latency_ms": 10,
            "cache_hit": False,
            "error": "",
            "refusal": False,
            "fallback": False,
            "status": "ready",
            "http_status": 200,
            "attempts": 1,
            "knowledge_sources": refs,
        }
    )
    rows = storage.list_ai_audit(task_id="new-task", feature="triage")
    assert len(rows) == 1
    assert rows[0]["knowledge_sources"] == refs
    assert [ref["id"] for ref in rows[0]["knowledge_sources"]] == [
        "docs:CONCEPTS.md:3:0",
        "plugin:plugins.ruoyi.x.Foo",
    ]


def test_triage_audit_callback_writes_knowledge_source_ids_to_sqlite(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    storage = Storage(str(tmp_path / "tasks.db"))
    with FakeLLMServer("ok") as srv:
        monkeypatch.setenv("RUOYI_AI_ENABLED", "1")
        monkeypatch.setenv("RUOYI_AI_BASE_URL", srv.base_url)
        monkeypatch.setenv("RUOYI_AI_MODEL", "mock-model")
        monkeypatch.setenv("RUOYI_AI_PROFILE", "local")
        monkeypatch.setenv("RUOYI_AI_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
        monkeypatch.setenv("RUOYI_AI_TRIAGE_LLM", "1")
        runtime = ai_bootstrap.resolve_runtime(
            None, feature="triage", explicit=True, cwd=str(tmp_path), home=str(tmp_path)
        )
        assert runtime.status == "ready"
        runtime.audit_callback = storage.save_ai_audit
        results = [
            ScanResult(
                kind="info",
                name="任意文件读取",
                status=STATUS_UNKNOWN,
                url="http://127.0.0.1:18080/common/download/resource",
                evidence="响应形态未知",
                unknown_reason="insufficient_evidence",
            )
        ]
        _report, envelope, _errors, _version = execute_triage(results, runtime, task_id="triage-kb")
        assert envelope["status"] == "ready"
    rows = storage.list_ai_audit(task_id="triage-kb", feature="triage")
    assert rows
    refs = rows[0]["knowledge_sources"]
    assert refs and all(ref.get("id") and ref.get("source") == "docs" for ref in refs)
    assert all("text" not in ref for ref in refs)


# ── 尾巴 4：思考型模型 token 估算与预算预留 ─────────────────────────────


def test_thinking_model_output_tokens_include_reasoning(tmp_path):
    for mode in ("thinking", "thinking_meta"):
        sub = tmp_path / mode
        sub.mkdir()
        with FakeLLMServer(mode) as srv:
            gw = _gateway(srv.base_url, sub)
            res = gw.complete(
                [{"role": "user", "content": "hello"}],
                feature="triage",
                prompt_version="triage-v2.2.0",
            )
            assert res.ok and res.content == "OK"
            assert gw.output_tokens >= 300, (mode, gw.output_tokens)
            rows = [json.loads(line) for line in (sub / "ai_audit.jsonl").read_text(encoding="utf-8").splitlines()]
            assert rows[-1]["output_tokens"] >= 300, mode


def test_finish_reason_length_counts_against_max_tokens(tmp_path):
    with FakeLLMServer("thinking_small_tokens") as srv:
        gw = _gateway(srv.base_url, tmp_path)
        res = gw.complete(
            [{"role": "user", "content": "hello"}],
            feature="doctor",
            prompt_version="preflight-v1.0.0",
            max_tokens=50,
        )
        assert res.ok and res.finish_reason == "length"
        assert gw.output_tokens >= 50


def test_budget_precheck_reserves_output_and_blocks_extra_response(tmp_path):
    with FakeLLMServer(["thinking", "ok"]) as srv:
        gw = _gateway(srv.base_url, tmp_path, budget_tokens=500, max_calls=20)
        first = gw.complete(
            [{"role": "user", "content": "hello"}],
            feature="triage",
            prompt_version="triage-v2.2.0",
            max_tokens=450,
        )
        assert first.ok is True
        assert gw.output_tokens >= 300  # 真实的思考消耗已计入
        second = gw.complete(
            [{"role": "user", "content": "hello"}],
            feature="triage",
            prompt_version="triage-v2.2.0",
            max_tokens=450,
        )
        assert second.ok is False and second.error == "budget_exhausted"
        assert len(srv.requests) == 1
