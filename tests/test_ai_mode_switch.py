# v2.6 WP-I：API 独立路由 / 三态开关 / 持久化 / 预检 / 409 ai_disabled / 侧车存储

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.ai_config import atomic_write_json
from lib.ai_schemas import ENVELOPE_KEYS, validate_envelope
from tests.fake_llm_server import FakeLLMServer


def _isolate_api(monkeypatch, tmp_path):
    for key in list(os.environ):
        if key.startswith("RUOYI_AI_") or key == "RUOYI_SCAN_AI_CONFIG":
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    return tmp_path / ".ruoyi-scan" / "ai.json"


def _write_config(path, *, base_url, model="mock-model", enabled=True, orchestrator=True, features=None):
    feats = {"triage": True, "report": True, "rescan_plan": True, "orchestrator": orchestrator}
    if features:
        feats.update(features)
    atomic_write_json(
        path,
        {
            "schema_version": 1,
            "enabled": enabled,
            "profile": "local",
            "data_level": "redacted",
            "profiles": {"local": {"base_url": base_url, "model": model}},
            "features": feats,
        },
    )


def test_api_zero_config_status_and_disabled_envelope(client, monkeypatch, tmp_path):
    _isolate_api(monkeypatch, tmp_path)
    r = client.get("/api/ai/status")
    assert r.status_code == 200
    data = r.json()
    assert data["enabled"] is False
    assert data["configured"] is False
    assert data["reason"] == "not_configured"
    assert data["orchestrator"]["state"] == "off"
    assert data["orchestrator"]["effective_mode"] == "pipeline"
    assert data["key_configured"] is False
    # 读取侧车：未启用返回 200 + 同构 disabled 信封
    r2 = client.get("/api/scan/nope/ai/analysis?feature=triage")
    assert r2.status_code == 200
    env = r2.json()
    assert list(env.keys()) == list(ENVELOPE_KEYS)
    assert env["status"] == "disabled"
    assert env["sections"] == []
    assert validate_envelope(env) == []
    # POST ai/* 409 ai_disabled
    for path in ("/api/scan/nope/ai/triage", "/api/scan/nope/ai/report", "/api/scan/nope/ai/analysis"):
        rp = client.post(path, json={"feature": "triage"})
        assert rp.status_code == 409, rp.text
        body = rp.json()
        assert body["error"] == "ai_disabled"
        assert body.get("hint")


def test_api_mode_switch_three_states_persistence_and_preflight(client, monkeypatch, tmp_path):
    cfg_path = _isolate_api(monkeypatch, tmp_path)
    with FakeLLMServer("ok") as srv:
        # 1) 未配置：点击开启 -> 意图持久化但状态降级（amber）
        r = client.post("/api/ai/mode", json={"enabled": True})
        assert r.status_code == 200
        data = r.json()
        assert data["enabled"] is True
        assert data["configured"] is False
        assert data["orchestrator"]["state"] == "on_degraded"
        assert data["orchestrator"]["reason"] == "not_configured"
        persisted = json.loads(cfg_path.read_text(encoding="utf-8"))
        assert persisted["enabled"] is True
        assert persisted["features"]["orchestrator"] is True

        # 2) 配置文件写入 provider 后：configured -> on（绿）
        _write_config(cfg_path, base_url=srv.base_url, enabled=True, orchestrator=True)
        r2 = client.get("/api/ai/status")
        s2 = r2.json()
        assert s2["configured"] is True and s2["enabled"] is True
        assert s2["orchestrator"]["state"] == "on"

        # 3) 预检成功 -> on，且 last_check 记录
        pf = client.post("/api/ai/preflight")
        assert pf.status_code == 200
        pf_data = pf.json()
        assert pf_data["ok"] is True
        assert pf_data["status"]["orchestrator"]["state"] == "on"
        assert pf_data["status"]["orchestrator"]["last_check"] is not None
        assert len(srv.requests) == 1

        # 4) 预检失败（401）-> 自动降级 amber，跨请求保留
        srv.mode = "auth_error"
        pf2 = client.post("/api/ai/preflight")
        assert pf2.status_code == 200
        pf2_data = pf2.json()
        assert pf2_data["ok"] is False
        assert pf2_data["reason"] == "connectivity_failed"
        assert pf2_data["status"]["orchestrator"]["state"] == "on_degraded"
        st3 = client.get("/api/ai/status").json()
        assert st3["orchestrator"]["state"] == "on_degraded"
        assert st3["orchestrator"]["reason"] == "connectivity_failed"

        # 5) 恢复成功 -> 重试检查回到 on
        srv.mode = "ok"
        pf3 = client.post("/api/ai/preflight")
        assert pf3.json()["ok"] is True
        assert pf3.json()["status"]["orchestrator"]["state"] == "on"

        # 5b) 思考型模型：小 max_tokens 会返回空 content；预检必须给足 token 且验证非空
        srv.mode = "thinking_small_tokens"
        pf_thinking = client.post("/api/ai/preflight")
        assert pf_thinking.json()["ok"] is True
        assert srv.requests[-1]["json"]["max_tokens"] >= 64
        srv.mode = "empty"
        pf_empty = client.post("/api/ai/preflight")
        assert pf_empty.json()["ok"] is False
        assert pf_empty.json()["detail"] == "empty_output"
        srv.mode = "ok"

        # 6) 关闭开关持久化 -> off
        roff = client.post("/api/ai/mode", json={"enabled": False})
        assert roff.status_code == 200
        off = roff.json()
        assert off["enabled"] is False
        assert off["orchestrator"]["state"] == "off"
        persisted_off = json.loads(cfg_path.read_text(encoding="utf-8"))
        assert persisted_off["enabled"] is False
        assert persisted_off["features"]["orchestrator"] is False


def test_api_mode_rejects_keys_and_bad_body(client, monkeypatch, tmp_path):
    _isolate_api(monkeypatch, tmp_path)
    r = client.post("/api/ai/mode", json={"enabled": True, "api_key": "secret"})
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_request"
    r2 = client.post("/api/ai/mode", json={"enabled": "yes"})
    assert r2.status_code == 400
    r3 = client.post("/api/ai/mode", json={})
    assert r3.status_code == 400


def test_api_kill_switch_overrides_mode_and_trigger(client, monkeypatch, tmp_path):
    cfg_path = _isolate_api(monkeypatch, tmp_path)
    with FakeLLMServer("ok") as srv:
        _write_config(cfg_path, base_url=srv.base_url, enabled=True, orchestrator=True)
        monkeypatch.setenv("RUOYI_AI_DISABLED", "1")
        st = client.get("/api/ai/status").json()
        assert st["hard_disabled"] is True
        assert st["orchestrator"]["state"] == "off"
        assert st["reason"] == "disabled_by_kill_switch"
        rm = client.post("/api/ai/mode", json={"enabled": True})
        assert rm.status_code == 409
        assert rm.json()["error"] == "ai_disabled"
        rt = client.post("/api/scan/t1/ai/triage")
        assert rt.status_code == 409
        assert rt.json()["error"] == "ai_disabled"
        assert len(srv.requests) == 0


def test_api_trigger_triage_and_report_store_envelope_and_audit(client, monkeypatch, tmp_path):
    cfg_path = _isolate_api(monkeypatch, tmp_path)
    with FakeLLMServer("ok") as srv:
        # D5：LLM 分流默认关闭；本用例断言审计里要有模型调用记录，必须显式开启
        _write_config(
            cfg_path,
            base_url=srv.base_url,
            enabled=True,
            orchestrator=False,
            features={"triage_llm": True},
        )
        storage = client.app.state.storage
        storage.save_task(
            "task-ai", {"task_id": "task-ai", "status": "done", "target": "http://target/", "started_at": 1.0}
        )
        storage.save_results(
            "task-ai",
            [
                {
                    "kind": "info",
                    "name": "file_read",
                    "status": "UNKNOWN",
                    "severity": "high",
                    "url": "http://target/a?token=secret123",
                    "evidence": "connection timeout password=hunter2",
                },
                {
                    "kind": "vuln",
                    "name": "任意文件读取",
                    "status": "CONFIRMED",
                    "severity": "high",
                    "url": "http://target/common/download/resource",
                    "evidence": "hit",
                    "fix_detail": "升级",
                },
            ],
        )
        rt = client.post("/api/scan/task-ai/ai/triage")
        assert rt.status_code == 200, rt.text
        env = rt.json()
        assert env["feature"] == "triage"
        assert env["status"] == "ready"
        assert validate_envelope(env) == []
        assert env["task_id"] == "task-ai"
        stored = client.get("/api/scan/task-ai/ai/analysis?feature=triage").json()
        assert stored == env
        # 审计落独立表；发往 LLM 的 payload 无凭据原文
        rows = storage.list_ai_audit(task_id="task-ai", feature="triage")
        assert rows and rows[0]["model"] == "mock-model"
        sent = json.dumps(srv.requests[-1]["json"], ensure_ascii=False)
        assert "secret123" not in sent
        assert "hunter2" not in sent

        rr = client.post("/api/scan/task-ai/ai/report", json={"lang": "zh"})
        assert rr.status_code == 200, rr.text
        env2 = rr.json()
        assert env2["feature"] == "report"
        assert env2["status"] == "ready"
        assert validate_envelope(env2) == []
        assert "Mock AI 分析" in env2["sections"][0]["markdown"]
        assert client.get("/api/scan/task-ai/ai/analysis?feature=report").json()["feature"] == "report"
        rows2 = storage.list_ai_audit(task_id="task-ai", feature="report")
        assert rows2


def test_api_fallback_endpoint(client, monkeypatch, tmp_path):
    cfg_path = _isolate_api(monkeypatch, tmp_path)
    with FakeLLMServer("ok") as srv:
        _write_config(cfg_path, base_url=srv.base_url, enabled=True, orchestrator=True)
        r = client.post("/api/scan/task-x/ai/fallback")
        assert r.status_code == 200
        data = r.json()
        assert data["effective_mode"] == "pipeline"
        assert data["fallback"] is True
        assert data["reason"] == "user_fallback"
        rows = client.app.state.storage.list_ai_audit(task_id="task-x", feature="ai_mode_fallback")
        assert rows and rows[0]["error"] == "user_fallback"
    # 未启用时 fallback 也返回 409 ai_disabled
    _isolate_api(monkeypatch, tmp_path)
    _write_config(cfg_path, base_url=srv.base_url, enabled=False, orchestrator=False)
    r2 = client.post("/api/scan/task-x/ai/fallback")
    assert r2.status_code == 409
    assert r2.json()["error"] == "ai_disabled"


def test_core_dto_has_no_ai_fields():
    from api.models.schemas import ScanResultDTO, ScanTaskDTO

    assert "ai_analysis" not in ScanTaskDTO.model_fields
    assert "ai_analysis" not in ScanResultDTO.model_fields
    assert not any("ai_" in name for name in ScanTaskDTO.model_fields)
    assert not any("ai_" in name for name in ScanResultDTO.model_fields)
