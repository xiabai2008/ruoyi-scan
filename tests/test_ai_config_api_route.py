# v2.8 桌面端一键配置：写非密配置接口（/api/ai/config）与供应商目录接口

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _isolate_home(monkeypatch, tmp_path):
    for key in list(os.environ):
        if key.startswith("RUOYI_AI_") or key == "RUOYI_SCAN_AI_CONFIG":
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    return tmp_path / ".ruoyi-scan" / "ai.json"


def test_providers_endpoint_exposes_catalog_without_secrets(client):
    resp = client.get("/api/ai/providers")
    assert resp.status_code == 200
    data = resp.json()
    assert data["providers"], "供应商目录不能为空"
    assert "openai" in data["api_formats"] and "anthropic" in data["api_formats"]
    text = resp.text
    assert "sk-" not in text
    for item in data["providers"]:
        assert "api_key" not in item
        assert item["api_format"] in data["api_formats"]


def test_post_ai_config_writes_non_secret_config(client, monkeypatch, tmp_path):
    cfg_path = _isolate_home(monkeypatch, tmp_path)
    resp = client.post(
        "/api/ai/config",
        json={
            "provider": "deepseek",
            "base_url": "https://api.deepseek.com/v1",
            "model": "deepseek-chat",
            "api_format": "openai",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["provider"] == "deepseek"
    assert data["model"] == "deepseek-chat"
    assert data["base_url"] == "https://api.deepseek.com/v1"
    assert data["api_format"] == "openai"
    raw = cfg_path.read_text(encoding="utf-8")
    stored = json.loads(raw)
    assert stored["enabled"] is True
    assert stored["profile"] == "fast"
    assert stored["profiles"]["fast"]["model"] == "deepseek-chat"
    assert stored["profiles"]["fast"]["provider"] == "deepseek"
    assert stored["profiles"]["fast"]["api_format"] == "openai"
    # 只登记密钥文件引用，配置里没有明文 Key
    assert stored["profiles"]["fast"]["api_key_file"] == "~/.ruoyi-scan/ai.key"
    assert "api_key" not in stored["profiles"]["fast"]
    assert "sk-" not in raw


def test_post_ai_config_writes_anthropic_format(client, monkeypatch, tmp_path):
    cfg_path = _isolate_home(monkeypatch, tmp_path)
    resp = client.post(
        "/api/ai/config",
        json={
            "provider": "zhipu-coding",
            "base_url": "https://open.bigmodel.cn/api/anthropic",
            "model": "glm-4.6",
            "api_format": "anthropic",
        },
    )
    assert resp.status_code == 200
    assert resp.json()["api_format"] == "anthropic"
    stored = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert stored["profiles"]["fast"]["api_format"] == "anthropic"


def test_key_file_written_locally_is_picked_up_by_engine(client, monkeypatch, tmp_path):
    """闭环：Key 落本机密钥文件 → 引擎读配置时能取到（配置里只留文件引用，无明文）。"""
    _isolate_home(monkeypatch, tmp_path)
    from lib.ai_config import user_key_path, write_secret_file

    write_secret_file(user_key_path(), "sk-local-secret")
    resp = client.post(
        "/api/ai/config",
        json={
            "provider": "deepseek",
            "base_url": "https://api.deepseek.com/v1",
            "model": "deepseek-chat",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["key_configured"] is True
    assert data["key_source"] == "api_key_file"
    raw = (tmp_path / ".ruoyi-scan" / "ai.json").read_text(encoding="utf-8")
    assert "sk-local-secret" not in raw


def test_post_ai_config_rejects_credential_fields(client, monkeypatch, tmp_path):
    _isolate_home(monkeypatch, tmp_path)
    resp = client.post(
        "/api/ai/config",
        json={"base_url": "https://api.deepseek.com/v1", "model": "m", "api_key": "sk-should-not-accepted"},
    )
    assert resp.status_code == 400
    assert "Key" in resp.json()["detail"]


def test_post_ai_config_rejects_nested_credential_fields(client, monkeypatch, tmp_path):
    _isolate_home(monkeypatch, tmp_path)
    resp = client.post(
        "/api/ai/config",
        json={"base_url": "https://api.deepseek.com/v1", "model": "m", "nested": {"secret": "x"}},
    )
    assert resp.status_code == 400


def test_post_ai_config_rejects_invalid_values(client, monkeypatch, tmp_path):
    _isolate_home(monkeypatch, tmp_path)
    bad_format = client.post(
        "/api/ai/config",
        json={"base_url": "https://api.deepseek.com/v1", "model": "m", "api_format": "grpc"},
    )
    assert bad_format.status_code == 400
    bad_url = client.post("/api/ai/config", json={"base_url": "not-a-url", "model": "m"})
    assert bad_url.status_code == 400
    no_model = client.post("/api/ai/config", json={"base_url": "https://api.deepseek.com/v1"})
    assert no_model.status_code == 400
    bad_key_path = client.post(
        "/api/ai/config",
        json={
            "base_url": "https://api.deepseek.com/v1",
            "model": "m",
            "api_key_file": "C:/Windows/System32/config/SAM",
        },
    )
    assert bad_key_path.status_code == 400


def test_post_ai_config_requires_admin_scope(client_factory, monkeypatch, tmp_path):
    _isolate_home(monkeypatch, tmp_path)
    payload = {"base_url": "https://api.deepseek.com/v1", "model": "deepseek-chat"}
    with client_factory(api_key="readkey:read,adminkey:admin") as client:
        denied = client.post("/api/ai/config", json=payload, headers={"X-API-Key": "readkey"})
        assert denied.status_code == 403
        allowed = client.post("/api/ai/config", json=payload, headers={"X-API-Key": "adminkey"})
        assert allowed.status_code == 200


def test_post_ai_config_respects_kill_switch(client, monkeypatch, tmp_path):
    _isolate_home(monkeypatch, tmp_path)
    monkeypatch.setenv("RUOYI_AI_DISABLED", "1")
    resp = client.post(
        "/api/ai/config",
        json={"base_url": "https://api.deepseek.com/v1", "model": "deepseek-chat"},
    )
    assert resp.status_code == 409
