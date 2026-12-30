"""v2.9 内置 Agent 轻量 AI 就绪探测（不 import lib.ai_*）单测。"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from lib.agent_gate import peek_agent_ai_status, status_hint


def _env(**extra: str) -> dict:
    env = {"HOME": "/tmp/agent-gate-home", "USERPROFILE": "/tmp/agent-gate-home"}
    env.update(extra)
    return env


def _write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")


def _config(base_url: str = "http://127.0.0.1:11434/v1", model: str = "m", **overrides) -> dict:
    data = {
        "schema_version": 1,
        "enabled": True,
        "profile": "local",
        "profiles": {"local": {"base_url": base_url, "model": model}},
        "features": {},
    }
    data.update(overrides)
    return data


def test_zero_config_is_not_configured(tmp_path):
    gate = peek_agent_ai_status(
        None, {"HOME": str(tmp_path), "USERPROFILE": str(tmp_path)}, cwd=str(tmp_path), home=str(tmp_path)
    )
    assert gate.status == "not_configured"
    assert gate.configured is False and gate.ready is False
    assert "未启用（可选）" in status_hint(gate)


def test_ready_local_config(tmp_path):
    _write(tmp_path / ".ruoyi-scan" / "ai.json", _config())
    gate = peek_agent_ai_status(
        None, {"HOME": str(tmp_path), "USERPROFILE": str(tmp_path)}, cwd=str(tmp_path), home=str(tmp_path)
    )
    assert gate.ready and gate.model == "m" and gate.profile == "local"
    assert "已启用" in status_hint(gate)


def test_enabled_false_is_disabled(tmp_path):
    _write(tmp_path / ".ruoyi-scan" / "ai.json", _config(enabled=False))
    gate = peek_agent_ai_status(
        None, {"HOME": str(tmp_path), "USERPROFILE": str(tmp_path)}, cwd=str(tmp_path), home=str(tmp_path)
    )
    assert gate.status == "disabled" and gate.reason == "disabled_by_config"


def test_kill_switch_wins_over_ready_config(tmp_path):
    _write(tmp_path / ".ruoyi-scan" / "ai.json", _config())
    env = {"HOME": str(tmp_path), "USERPROFILE": str(tmp_path), "RUOYI_AI_DISABLED": "1"}
    gate = peek_agent_ai_status(None, env, cwd=str(tmp_path), home=str(tmp_path))
    assert gate.status == "disabled" and gate.reason == "disabled_by_kill_switch"
    gate_cli = peek_agent_ai_status(
        SimpleNamespace(ai_disabled=True),
        {"HOME": str(tmp_path), "USERPROFILE": str(tmp_path)},
        cwd=str(tmp_path),
        home=str(tmp_path),
    )
    assert gate_cli.reason == "disabled_by_kill_switch"


def test_non_loopback_requires_key(tmp_path):
    cfg_path = tmp_path / ".ruoyi-scan" / "ai.json"
    _write(cfg_path, _config(base_url="https://api.example.com/v1"))
    env = {"HOME": str(tmp_path), "USERPROFILE": str(tmp_path)}
    gate = peek_agent_ai_status(None, env, cwd=str(tmp_path), home=str(tmp_path))
    assert gate.status == "not_configured" and gate.reason == "missing_key"
    with_key = dict(env, RUOYI_AI_API_KEY="sk-test")
    assert peek_agent_ai_status(None, with_key, cwd=str(tmp_path), home=str(tmp_path)).ready
    key_file = tmp_path / "key.txt"
    key_file.write_text("sk-file", encoding="utf-8")
    _write(
        cfg_path,
        _config(
            base_url="https://api.example.com/v1",
            profiles={"local": {"base_url": "https://api.example.com/v1", "model": "m", "api_key_file": str(key_file)}},
        ),
    )
    assert peek_agent_ai_status(None, env, cwd=str(tmp_path), home=str(tmp_path)).ready
    _write(
        cfg_path,
        _config(
            base_url="https://api.example.com/v1",
            profiles={"local": {"base_url": "https://api.example.com/v1", "model": "m", "api_key_env": "MY_TEST_KEY"}},
        ),
    )
    assert peek_agent_ai_status(None, dict(env, MY_TEST_KEY="x"), cwd=str(tmp_path), home=str(tmp_path)).ready
    assert not peek_agent_ai_status(None, env, cwd=str(tmp_path), home=str(tmp_path)).ready


def test_layering_project_env_cli_and_explicit_config(tmp_path):
    home = tmp_path / "home"
    cwd = tmp_path / "proj"
    _write(home / ".ruoyi-scan" / "ai.json", _config(base_url="http://127.0.0.1:1111/v1", model="user-model"))
    _write(cwd / ".ruoyi-scan" / "ai.json", _config(base_url="http://127.0.0.1:2222/v1", model="proj-model"))
    env = {"HOME": str(home), "USERPROFILE": str(home)}
    gate = peek_agent_ai_status(None, env, cwd=str(cwd), home=str(home))
    assert gate.model == "proj-model" and gate.ready
    env_model = dict(env, RUOYI_AI_MODEL="env-model", RUOYI_AI_PROFILE="fast")
    gate2 = peek_agent_ai_status(None, env_model, cwd=str(cwd), home=str(home))
    assert gate2.model == "env-model" and gate2.profile == "fast"
    assert not gate2.ready  # fast profile 无端点 -> not_configured
    cli = SimpleNamespace(ai_provider_profile="local", ai_model="cli-model", ai_base_url="http://127.0.0.1:3333/v1")
    gate3 = peek_agent_ai_status(cli, env, cwd=str(cwd), home=str(home))
    assert gate3.model == "cli-model" and gate3.ready

    explicit = tmp_path / "explicit.json"
    _write(explicit, _config(base_url="http://127.0.0.1:4444/v1", model="explicit-model"))
    env_explicit = dict(env, RUOYI_SCAN_AI_CONFIG=str(explicit))
    gate4 = peek_agent_ai_status(None, env_explicit, cwd=str(cwd), home=str(home))
    assert gate4.model == "explicit-model" and gate4.ready


def test_invalid_url_and_model_missing(tmp_path):
    _write(tmp_path / ".ruoyi-scan" / "ai.json", _config(base_url="ftp://bad", model="m"))
    env = {"HOME": str(tmp_path), "USERPROFILE": str(tmp_path)}
    gate = peek_agent_ai_status(None, env, cwd=str(tmp_path), home=str(tmp_path))
    assert gate.status == "not_configured" and gate.reason == "invalid_config"
    _write(tmp_path / ".ruoyi-scan" / "ai.json", _config(model=""))
    gate2 = peek_agent_ai_status(None, env, cwd=str(tmp_path), home=str(tmp_path))
    assert gate2.reason == "not_configured"
    assert "未启用（可选）" in status_hint(gate2)
    assert "未启用（可选）" in status_hint(
        type(gate)(status="unavailable", reason="unavailable", enabled=False, configured=False)
    )
