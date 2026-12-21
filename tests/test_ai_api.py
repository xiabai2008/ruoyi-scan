# v2.6 WP-B/WP-C API：analyze 缓存/force、export 增强版、Key 拒绝、权限分级

import hashlib
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.ai_config import atomic_write_json
from lib.ai_schemas import ENVELOPE_KEYS, validate_envelope
from tests.fake_llm_server import FakeLLMServer


def _isolate(monkeypatch, tmp_path):
    for key in list(os.environ):
        if key.startswith("RUOYI_AI_") or key == "RUOYI_SCAN_AI_CONFIG":
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    return tmp_path / ".ruoyi-scan" / "ai.json"


def _write_config(path, base_url, *, enabled=True, features=None):
    feats = {"triage": True, "report": True, "rescan_plan": True, "orchestrator": False}
    if features:
        feats.update(features)
    atomic_write_json(
        path,
        {
            "schema_version": 1,
            "enabled": enabled,
            "profile": "local",
            "data_level": "redacted",
            "profiles": {"local": {"base_url": base_url, "model": "mock-model"}},
            "features": feats,
        },
    )


def _seed_task(client):
    storage = client.app.state.storage
    storage.save_task(
        "task-api",
        {"task_id": "task-api", "status": "done", "target": "http://127.0.0.1:18080/", "started_at": 1.0},
    )
    storage.save_results(
        "task-api",
        [
            {
                "kind": "info",
                "name": "file_read",
                "status": "UNKNOWN",
                "severity": "high",
                "unknown_reason": "insufficient_evidence",
                "url": "http://127.0.0.1:18080/a?token=secret123",
                "evidence": "响应形态未知 password=hunter2",
            },
            {
                "kind": "vuln",
                "name": "任意文件读取",
                "status": "CONFIRMED",
                "severity": "high",
                "url": "http://127.0.0.1:18080/common/download/resource",
                "evidence": "root:x:0:0",
                "fix": "升级若依",
                "fix_detail": "升级若依至 4.7+",
                "cve": "CVE-2023-12345",
                "cvss_score": 7.5,
                "compliance": {"等保2.0": "8.1.4"},
            },
        ],
    )
    return storage


def test_analyze_cache_force_and_export(client, monkeypatch, tmp_path):
    cfg_path = _isolate(monkeypatch, tmp_path)
    with FakeLLMServer("ok") as srv:
        _write_config(cfg_path, srv.base_url)
        storage = _seed_task(client)
        r1 = client.post("/api/scan/task-api/ai/analyze", json={"lang": "zh"})
        assert r1.status_code == 200, r1.text
        env = r1.json()
        assert env["feature"] == "report" and env["status"] == "ready"
        assert list(env.keys()) == list(ENVELOPE_KEYS)
        assert validate_envelope(env) == []
        calls_after_first = len(srv.requests)
        assert calls_after_first >= 1
        # 再次请求（未 force）直接返回缓存，不再调用 LLM
        r2 = client.post("/api/scan/task-api/ai/analyze", json={"lang": "zh"})
        assert r2.status_code == 200 and r2.json()["generated_at"] == env["generated_at"]
        assert len(srv.requests) == calls_after_first
        # force=true 重新分析
        r3 = client.post("/api/scan/task-api/ai/analyze", json={"lang": "zh", "force": True})
        assert r3.status_code == 200
        assert len(srv.requests) > calls_after_first
        # triage 也可通过 analyze 触发并缓存
        r4 = client.post("/api/scan/task-api/ai/analyze", json={"feature": "triage"})
        assert r4.status_code == 200 and r4.json()["feature"] == "triage"
        triage_calls = len(srv.requests)
        r5 = client.post("/api/scan/task-api/ai/analyze", json={"feature": "triage"})
        assert r5.json()["feature"] == "triage"
        assert len(srv.requests) == triage_calls
        # GET 读取
        got = client.get("/api/scan/task-api/ai/analysis?feature=report").json()
        assert got["feature"] == "report"
        # 审计表有记录
        rows = storage.list_ai_audit(task_id="task-api", feature="report")
        assert rows and rows[0]["model"] == "mock-model"
        assert "secret123" not in json.dumps(srv.requests, ensure_ascii=False)
        assert "hunter2" not in json.dumps(srv.requests, ensure_ascii=False)

    # export：独立增强版 HTML，不覆盖基础报告
    base = tmp_path / "task-api_report.html"
    base.write_text("<html><body><h1>BASE REPORT</h1></body></html>", encoding="utf-8")
    base_hash = hashlib.sha256(base.read_bytes()).hexdigest()
    import api.routes.report as report_route

    monkeypatch.setattr(
        report_route,
        "_find_report_file",
        lambda task_id, fmt, registry=None, dir_listing=None: str(base) if fmt == "html" else "",
    )
    ex = client.post("/api/scan/task-api/ai/export")
    assert ex.status_code == 200, ex.text
    data = ex.json()
    assert data["base_report_untouched"] is True
    assert data["filename"].endswith(".ai.html")
    assert "BASE REPORT" in data["html"]
    assert "AI 增强版（AI 生成，仅供参考）" in data["html"]
    assert hashlib.sha256(base.read_bytes()).hexdigest() == base_hash
    assert Path(data["written_path"]).is_file()
    assert Path(data["written_path"]).name.endswith(".ai.html")


def test_export_without_analysis_returns_409_and_key_fields_rejected(client, monkeypatch, tmp_path):
    cfg_path = _isolate(monkeypatch, tmp_path)
    with FakeLLMServer("ok") as srv:
        _write_config(cfg_path, srv.base_url)
        _seed_task(client)
        ex = client.post("/api/scan/task-api/ai/export")
        assert ex.status_code == 409
        assert ex.json()["error"] == "ai_analysis_missing"
        for path in (
            "/api/scan/task-api/ai/analyze",
            "/api/scan/task-api/ai/analysis",
            "/api/scan/task-api/ai/triage",
            "/api/scan/task-api/ai/report",
            "/api/scan/task-api/ai/export",
        ):
            r = client.post(path, json={"api_key": "sk-should-not-be-accepted"})
            assert r.status_code == 400, (path, r.text)
            assert r.json()["error"] == "invalid_request"


def test_export_xss_escaped(client, monkeypatch, tmp_path):
    cfg_path = _isolate(monkeypatch, tmp_path)
    with FakeLLMServer("xss") as srv:
        _write_config(cfg_path, srv.base_url)
        _seed_task(client)
        r = client.post("/api/scan/task-api/ai/analyze", json={"lang": "zh"})
        assert r.status_code == 200 and r.json()["status"] == "ready"
        base = tmp_path / "task-api_report.html"
        base.write_text("<html><body><h1>BASE</h1></body></html>", encoding="utf-8")
        import api.routes.report as report_route

        monkeypatch.setattr(
            report_route,
            "_find_report_file",
            lambda task_id, fmt, registry=None, dir_listing=None: str(base) if fmt == "html" else "",
        )
        ex = client.post("/api/scan/task-api/ai/export")
        assert ex.status_code == 200
        html = ex.json()["html"]
        assert "<script>alert(1)</script>" not in html
        assert "&lt;script&gt;" in html
        assert "<img" not in html


def test_cached_analysis_still_respects_kill_switch_on_post(client, monkeypatch, tmp_path):
    cfg_path = _isolate(monkeypatch, tmp_path)
    with FakeLLMServer("ok") as srv:
        _write_config(cfg_path, srv.base_url)
        _seed_task(client)
        r = client.post("/api/scan/task-api/ai/analyze", json={"feature": "report"})
        assert r.status_code == 200 and r.json()["status"] == "ready"
        rt = client.post("/api/scan/task-api/ai/analyze", json={"feature": "triage"})
        assert rt.status_code == 200 and rt.json()["feature"] == "triage"
        # 开启 kill switch 后，即使两类缓存都已存在，POST 也必须 409；GET 仍可读取已存侧车
        monkeypatch.setenv("RUOYI_AI_DISABLED", "1")
        for feature in ("report", "triage"):
            r2 = client.post("/api/scan/task-api/ai/analyze", json={"feature": feature})
            assert r2.status_code == 409, (feature, r2.text)
            assert r2.json()["error"] == "ai_disabled"
        r4 = client.post("/api/scan/task-api/ai/analysis", json={"feature": "triage"})
        assert r4.status_code == 409 and r4.json()["error"] == "ai_disabled"
        got = client.get("/api/scan/task-api/ai/analysis?feature=report")
        assert got.status_code == 200 and got.json()["feature"] == "report"


def test_ai_post_permission_scopes(client_factory, monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    with client_factory(api_key="readkey:read,scankey:scan,adminkey:admin") as c:
        r_read = c.post("/api/scan/task-x/ai/analyze", json={}, headers={"X-API-Key": "readkey"})
        assert r_read.status_code == 403
        r_scan = c.post("/api/scan/task-x/ai/analyze", json={}, headers={"X-API-Key": "scankey"})
        assert r_scan.status_code == 409  # 权限通过，但 AI 未配置
        assert r_scan.json()["error"] == "ai_disabled"
        r_mode_scan = c.post("/api/ai/mode", json={"enabled": True}, headers={"X-API-Key": "scankey"})
        assert r_mode_scan.status_code == 403
        r_mode_admin = c.post("/api/ai/mode", json={"enabled": True}, headers={"X-API-Key": "adminkey"})
        assert r_mode_admin.status_code == 200
