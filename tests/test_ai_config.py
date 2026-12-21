# v2.6 WP-I：三层 AI 配置优先级 / 来源溯源 / 损坏配置 / kill switch 测试

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.ai_config import (
    is_loopback_url,
    resolve_ai_config,
    update_user_config_fields,
    user_config_path,
    write_secret_file,
)


def _write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def _base_env(**extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith("RUOYI_AI_") and k != "RUOYI_SCAN_AI_CONFIG"}
    env.update(extra)
    return env


def test_zero_config_defaults(tmp_path):
    cfg = resolve_ai_config(None, _base_env(), cwd=str(tmp_path), home=str(tmp_path))
    assert cfg.enabled is False
    assert cfg.configured is False
    assert cfg.not_configured_reason == "not_configured"
    assert cfg.data_level == "redacted"
    assert cfg.profile == "local"
    assert cfg.hard_disabled is False
    assert all(v is False for v in cfg.features.values())
    assert all(src == "default" for src in cfg.sources.values())
    summary = cfg.provider_summary()
    assert summary["enabled"] is False
    assert summary["configured"] is False
    assert summary["reason"] == "not_configured"
    assert "api_key" not in summary or "***" not in json.dumps(summary)


def test_priority_default_user_project_env_cli(tmp_path):
    user = tmp_path / "home" / ".ruoyi-scan" / "ai.json"
    proj = tmp_path / "proj" / ".ruoyi-scan" / "ai.json"
    _write_json(
        user,
        {
            "enabled": True,
            "profile": "local",
            "data_level": "metadata",
            "profiles": {
                "local": {"base_url": "http://127.0.0.1:11434/v1", "model": "user-model"},
                "fast": {"base_url": "http://127.0.0.1:8000/v1", "model": "user-fast"},
                "strong": {"base_url": "http://127.0.0.1:9000/v1", "model": "user-strong"},
            },
            "features": {"triage": True, "report": True},
        },
    )
    _write_json(
        proj,
        {
            "profile": "fast",
            "data_level": "full",
            "features": {"report": False},
            "profiles": {"fast": {"model": "project-fast"}},
        },
    )
    env = _base_env(RUOYI_AI_PROFILE="local", RUOYI_AI_MODEL="env-model")
    cfg = resolve_ai_config(None, env, cwd=str(tmp_path / "proj"), home=str(tmp_path / "home"))
    # 文件层合并：project profile=fast，但 env RUOYI_AI_PROFILE=local 覆盖
    assert cfg.profile == "local"
    assert cfg.sources["profile"] == "env"
    assert cfg.model == "env-model"
    assert cfg.sources["model"] == "env"
    # 项目配置覆盖用户配置的 features.report
    assert cfg.features["triage"] is True
    assert cfg.features["report"] is False
    assert cfg.sources["features"] == "project"
    # CLI 最高
    cfg2 = resolve_ai_config(
        {"ai_provider_profile": "strong", "ai_model": "cli-model", "ai_data_level": "metadata"},
        env,
        cwd=str(tmp_path / "proj"),
        home=str(tmp_path / "home"),
    )
    assert cfg2.profile == "strong"
    assert cfg2.sources["profile"] == "cli"
    assert cfg2.model == "cli-model"
    assert cfg2.sources["model"] == "cli"
    assert cfg2.data_level == "metadata"
    assert cfg2.sources["data_level"] == "cli"
    assert cfg2.base_url == "http://127.0.0.1:9000/v1"


def test_project_config_forbids_key_fields_but_not_whole_config(tmp_path):
    proj = tmp_path / "proj" / ".ruoyi-scan" / "ai.json"
    _write_json(
        proj,
        {
            "enabled": True,
            "profile": "fast",
            "profiles": {
                "fast": {
                    "base_url": "http://127.0.0.1:9000/v1",
                    "model": "m",
                    "api_key_file": "/tmp/secret.key",
                    "api_key": "plaintext-should-be-ignored",
                }
            },
        },
    )
    cfg = resolve_ai_config(None, _base_env(), cwd=str(tmp_path / "proj"), home=str(tmp_path / "home"))
    assert any("project_secret_field_ignored" == e.get("error") for e in cfg.parse_errors)
    assert "api_key_file" not in cfg.profiles["fast"]
    assert "api_key" not in cfg.profiles["fast"]
    # 因为端点本地回环，仍可配置成功（项目配置其余字段生效）
    assert cfg.configured is True
    assert cfg.profile == "fast"


def test_explicit_config_path_replaces_file_layers(tmp_path):
    user = tmp_path / "home" / ".ruoyi-scan" / "ai.json"
    _write_json(
        user,
        {
            "enabled": True,
            "profile": "local",
            "profiles": {"local": {"base_url": "http://127.0.0.1:1/v1", "model": "user"}},
        },
    )
    exp = tmp_path / "explicit.json"
    _write_json(
        exp,
        {
            "enabled": False,
            "profile": "local",
            "profiles": {"local": {"base_url": "http://127.0.0.1:2/v1", "model": "explicit"}},
        },
    )
    cfg = resolve_ai_config({"ai_config": str(exp)}, _base_env(), cwd=str(tmp_path), home=str(tmp_path / "home"))
    assert cfg.enabled is False
    assert cfg.model == "explicit"
    # 环境变量仍可覆盖显式配置
    env = _base_env(RUOYI_SCAN_AI_CONFIG=str(exp), RUOYI_AI_MODEL="env-wins")
    cfg2 = resolve_ai_config(None, env, cwd=str(tmp_path), home=str(tmp_path / "home"))
    assert cfg2.model == "env-wins"


def test_corrupt_and_invalid_configs_do_not_raise(tmp_path):
    user = tmp_path / "home" / ".ruoyi-scan" / "ai.json"
    user.parent.mkdir(parents=True, exist_ok=True)
    user.write_text("{not valid json", encoding="utf-8")
    cfg = resolve_ai_config(None, _base_env(), cwd=str(tmp_path), home=str(tmp_path / "home"))
    assert cfg.configured is False
    assert cfg.enabled is False
    assert any(e["error"] == "invalid_json" for e in cfg.parse_errors)

    # 字段类型错误 → 整层按未配置处理
    _write_json(user, {"enabled": "yes-please", "profile": "local"})
    cfg2 = resolve_ai_config(None, _base_env(), cwd=str(tmp_path), home=str(tmp_path / "home"))
    assert cfg2.configured is False
    assert any(e.get("field") == "enabled" and e["error"] == "invalid_config" for e in cfg2.parse_errors)

    # 非 dict 根
    user.write_text("[]", encoding="utf-8")
    cfg3 = resolve_ai_config(None, _base_env(), cwd=str(tmp_path), home=str(tmp_path / "home"))
    assert cfg3.configured is False
    assert any(e["error"] == "invalid_config" for e in cfg3.parse_errors)


def test_kill_switch_wins_over_everything(tmp_path):
    user = tmp_path / "home" / ".ruoyi-scan" / "ai.json"
    _write_json(
        user,
        {
            "enabled": True,
            "profile": "local",
            "profiles": {"local": {"base_url": "http://127.0.0.1:11434/v1", "model": "m"}},
            "features": {"triage": True},
        },
    )
    cfg = resolve_ai_config(
        {"ai_disabled": True, "ai_provider_profile": "local"},
        _base_env(),
        cwd=str(tmp_path),
        home=str(tmp_path / "home"),
    )
    assert cfg.hard_disabled is True
    allowed, reason = cfg.feature_allowed("triage", explicit=True)
    assert allowed is False
    assert reason == "disabled_by_kill_switch"

    cfg_env = resolve_ai_config(
        None,
        _base_env(RUOYI_AI_DISABLED="1"),
        cwd=str(tmp_path),
        home=str(tmp_path / "home"),
    )
    assert cfg_env.hard_disabled is True
    allowed2, reason2 = cfg_env.feature_allowed("triage", explicit=True)
    assert allowed2 is False and reason2 == "disabled_by_kill_switch"


def test_env_enabled_false_still_allows_explicit_request(tmp_path):
    user = tmp_path / "home" / ".ruoyi-scan" / "ai.json"
    _write_json(
        user,
        {
            "enabled": True,
            "profile": "local",
            "profiles": {"local": {"base_url": "http://127.0.0.1:11434/v1", "model": "m"}},
            "features": {"triage": True},
        },
    )
    cfg = resolve_ai_config(None, _base_env(RUOYI_AI_ENABLED="0"), cwd=str(tmp_path), home=str(tmp_path / "home"))
    assert cfg.enabled is False
    assert cfg.feature_allowed("triage", explicit=False)[0] is False
    assert cfg.feature_allowed("triage", explicit=True)[0] is True


def test_key_resolution_order_and_redaction(tmp_path):
    home = tmp_path / "home"
    user = home / ".ruoyi-scan" / "ai.json"
    key_file = home / ".ruoyi-scan" / "ai.key"
    env_key_file = tmp_path / "env.key"
    write_secret_file(key_file, "file-secret")
    write_secret_file(env_key_file, "envfile-secret")
    _write_json(
        user,
        {
            "enabled": True,
            "profile": "fast",
            "profiles": {
                "fast": {
                    "base_url": "https://api.example.com/v1",
                    "model": "m",
                    "api_key_file": str(key_file),
                }
            },
        },
    )
    env = _base_env()
    cfg_file = resolve_ai_config(None, env, cwd=str(tmp_path), home=str(home))
    assert cfg_file.api_key == "file-secret"
    assert cfg_file.api_key_source == "api_key_file"
    assert cfg_file.configured is True
    assert "file-secret" not in json.dumps(cfg_file.provider_summary(), ensure_ascii=False)

    env2 = _base_env(RUOYI_AI_API_KEY="env-secret")
    cfg_env = resolve_ai_config(None, env2, cwd=str(tmp_path), home=str(home))
    assert cfg_env.api_key == "env-secret"
    assert cfg_env.api_key_source == "env"

    cfg_cli = resolve_ai_config({"ai_api_key": "cli-secret"}, env2, cwd=str(tmp_path), home=str(home))
    assert cfg_cli.api_key == "cli-secret"
    assert cfg_cli.api_key_source == "cli"
    assert "cli-secret" not in json.dumps(cfg_cli.provider_summary(), ensure_ascii=False)

    env3 = _base_env(RUOYI_AI_KEY_FILE=str(env_key_file))
    _write_json(
        user,
        {
            "enabled": True,
            "profile": "fast",
            "profiles": {"fast": {"base_url": "https://api.example.com/v1", "model": "m"}},
        },
    )
    cfg_envfile = resolve_ai_config(None, env3, cwd=str(tmp_path), home=str(home))
    assert cfg_envfile.api_key == "envfile-secret"
    assert cfg_envfile.api_key_source == "env_key_file"


def test_api_key_env_reference(tmp_path):
    user = tmp_path / "home" / ".ruoyi-scan" / "ai.json"
    _write_json(
        user,
        {
            "enabled": True,
            "profile": "fast",
            "profiles": {
                "fast": {
                    "base_url": "https://api.example.com/v1",
                    "model": "m",
                    "api_key_env": "MY_CUSTOM_AI_KEY",
                }
            },
        },
    )
    cfg_missing = resolve_ai_config(None, _base_env(), cwd=str(tmp_path), home=str(tmp_path / "home"))
    assert cfg_missing.configured is False
    assert cfg_missing.not_configured_reason == "missing_key"
    assert any("MY_CUSTOM_AI_KEY" in w for w in cfg_missing.warnings)
    cfg_ok = resolve_ai_config(
        None, _base_env(MY_CUSTOM_AI_KEY="custom-secret"), cwd=str(tmp_path), home=str(tmp_path / "home")
    )
    assert cfg_ok.api_key == "custom-secret"
    assert cfg_ok.configured is True


def test_cloud_requires_key_local_allows_empty_key_and_full_level(tmp_path):
    assert is_loopback_url("http://127.0.0.1:11434/v1") is True
    assert is_loopback_url("http://localhost:1234/v1") is True
    assert is_loopback_url("http://[::1]:1234/v1") is True
    assert is_loopback_url("https://api.example.com/v1") is False

    user = tmp_path / "home" / ".ruoyi-scan" / "ai.json"
    _write_json(
        user,
        {
            "enabled": True,
            "profile": "local",
            "data_level": "full",
            "profiles": {"local": {"base_url": "http://127.0.0.1:11434/v1", "model": "m"}},
        },
    )
    cfg = resolve_ai_config(None, _base_env(), cwd=str(tmp_path), home=str(tmp_path / "home"))
    assert cfg.configured is True
    assert cfg.has_key is False
    assert cfg.data_level == "full"

    _write_json(
        user,
        {
            "enabled": True,
            "profile": "fast",
            "data_level": "full",
            "profiles": {"fast": {"base_url": "https://api.example.com/v1", "model": "m"}},
        },
    )
    cfg2 = resolve_ai_config(None, _base_env(), cwd=str(tmp_path), home=str(tmp_path / "home"))
    assert cfg2.configured is False
    assert cfg2.not_configured_reason == "missing_key"
    assert cfg2.data_level == "redacted"
    assert any("full" in w for w in cfg2.warnings)


def test_reasoning_effort_config_and_env(tmp_path):
    user = tmp_path / "home" / ".ruoyi-scan" / "ai.json"
    _write_json(
        user,
        {
            "enabled": True,
            "profile": "local",
            "reasoning_effort": "none",
            "profiles": {"local": {"base_url": "http://127.0.0.1:11434/v1", "model": "qwen3.5:9b"}},
        },
    )
    cfg = resolve_ai_config(None, _base_env(), cwd=str(tmp_path), home=str(tmp_path / "home"))
    assert cfg.reasoning_effort == "none"
    assert cfg.sources["reasoning_effort"] == "user"
    cfg_env = resolve_ai_config(
        None, _base_env(RUOYI_AI_REASONING_EFFORT="low"), cwd=str(tmp_path), home=str(tmp_path / "home")
    )
    assert cfg_env.reasoning_effort == "low"
    assert cfg_env.sources["reasoning_effort"] == "env"
    _write_json(
        user,
        {
            "enabled": True,
            "profile": "local",
            "reasoning_effort": "bogus",
            "profiles": {"local": {"base_url": "http://127.0.0.1:11434/v1", "model": "m"}},
        },
    )
    cfg_bad = resolve_ai_config(None, _base_env(), cwd=str(tmp_path), home=str(tmp_path / "home"))
    assert cfg_bad.configured is False
    assert cfg_bad.not_configured_reason == "invalid_config"


def test_triage_llm_opt_in_is_explicit_only(tmp_path):
    """D5：LLM 分流默认关闭；只有 --ai-triage-llm / RUOYI_AI_TRIAGE_LLM=1 显式开启才打开。"""
    env = _base_env()
    cfg = resolve_ai_config(None, env, cwd=str(tmp_path), home=str(tmp_path))
    assert cfg.features["triage_llm"] is False
    assert cfg.triage_llm_enabled is False
    cfg_env = resolve_ai_config(None, _base_env(RUOYI_AI_TRIAGE_LLM="1"), cwd=str(tmp_path), home=str(tmp_path))
    assert cfg_env.features["triage_llm"] is True
    assert cfg_env.triage_llm_enabled is True
    assert cfg_env.sources["features"] == "env"
    cfg_cli = resolve_ai_config({"ai_triage_llm": True}, env, cwd=str(tmp_path), home=str(tmp_path))
    assert cfg_cli.features["triage_llm"] is True
    assert cfg_cli.sources["features"] == "cli"


def test_update_user_config_fields_ignores_secrets(tmp_path):
    path = tmp_path / "ai.json"
    update_user_config_fields(
        {"enabled": True, "api_key": "should-not-write"}, features={"orchestrator": True}, path=path
    )
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["enabled"] is True
    assert data["features"]["orchestrator"] is True
    assert "api_key" not in data
    # user_config_path 默认指向 ~/.ruoyi-scan/ai.json
    assert str(user_config_path("/tmp/x")).replace("\\", "/").endswith("/tmp/x/.ruoyi-scan/ai.json")
