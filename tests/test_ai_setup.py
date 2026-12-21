# v2.6 WP-I：--ai-setup / --ai-status / --ai-doctor 非交互、权限、幂等、Key 不回显

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config.ai_settings import PRESETS
from lib import ai_setup
from lib.ai_config import resolve_ai_config
from main import build_parser
from tests.fake_llm_server import FakeLLMServer


@pytest.fixture(autouse=True)
def _verbose_emit(monkeypatch):
    import lib.output as output_mod

    monkeypatch.setattr(output_mod, "_quiet", False)


def _parse(argv):
    return build_parser().parse_args(argv)


def _isolate(monkeypatch, tmp_path):
    for key in list(os.environ):
        if key.startswith("RUOYI_AI_") or key == "RUOYI_SCAN_AI_CONFIG":
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    return tmp_path / ".ruoyi-scan" / "ai.json"


def test_non_tty_setup_does_not_hang_or_write(monkeypatch, tmp_path, capsys):
    cfg_path = _isolate(monkeypatch, tmp_path)
    args = _parse(["--ai-setup"])
    code = ai_setup.run_ai_setup_mode(args)
    assert code == 0
    out = capsys.readouterr().out
    assert "--preset ollama" in out
    assert "--non-interactive" in out
    assert not cfg_path.exists()


def test_ollama_preset_non_interactive_idempotent(monkeypatch, tmp_path, capsys):
    cfg_path = _isolate(monkeypatch, tmp_path)
    args = _parse(["--ai-setup", "--preset", "ollama", "--model", "qwen2.5:7b", "--non-interactive"])
    assert ai_setup.run_ai_setup_mode(args) == 0
    first = cfg_path.read_text(encoding="utf-8")
    data = json.loads(first)
    assert data["schema_version"] == 1
    assert data["enabled"] is True
    assert data["profile"] == "local"
    assert data["profiles"]["local"]["base_url"] == "http://127.0.0.1:11434/v1"
    assert data["profiles"]["local"]["model"] == "qwen2.5:7b"
    assert "api_key" not in json.dumps(data)
    assert "api_key_file" not in json.dumps(data)
    assert data["features"]["triage"] is True
    assert data["features"]["report"] is True
    assert data["features"]["rescan_plan"] is True
    assert data["features"]["orchestrator"] is False
    out = capsys.readouterr().out
    assert "Key=未配置" in out
    assert "qwen2.5:7b" in out
    # 幂等：重复执行得到完全相同文件
    assert ai_setup.run_ai_setup_mode(args) == 0
    out2 = capsys.readouterr().out
    assert "Key=未配置" in out2
    assert cfg_path.read_text(encoding="utf-8") == first
    if os.name == "posix":
        assert (cfg_path.stat().st_mode & 0o777) == 0o600
    # setup 后解析为已配置（本地无 Key 允许）
    cfg = resolve_ai_config(None, dict(os.environ), cwd=str(tmp_path), home=str(tmp_path))
    assert cfg.enabled is True and cfg.configured is True and cfg.has_key is False


def test_ollama_preset_applies_runtime_defaults_and_hint(monkeypatch, tmp_path, capsys):
    """F5：--ai-setup 必须真正落地 preset 的 reasoning_effort/timeout_sec/deadline_sec，并打印 hint。"""
    cfg_path = _isolate(monkeypatch, tmp_path)
    args = _parse(["--ai-setup", "--preset", "ollama", "--model", "qwen2.5:7b", "--non-interactive"])
    assert ai_setup.run_ai_setup_mode(args) == 0
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert data["reasoning_effort"] == "none"
    assert data["timeout_sec"] == 120.0
    assert data["deadline_sec"] == 120.0
    out = capsys.readouterr().out
    assert "reasoning_effort=none" in out
    assert "timeout_sec=120.0" in out
    assert "deadline_sec=120.0" in out
    assert PRESETS["ollama"]["hint"] in out
    # 落盘后真正生效（不再落到 60s 超时 / 20s deadline）
    cfg = resolve_ai_config(None, dict(os.environ), cwd=str(tmp_path), home=str(tmp_path))
    assert cfg.reasoning_effort == "none"
    assert cfg.timeout_sec == 120.0
    assert cfg.deadline_sec == 120.0
    # 幂等：重复 --ai-setup 不改写已落盘的值
    assert ai_setup.run_ai_setup_mode(args) == 0
    data2 = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert data2["reasoning_effort"] == "none"
    assert data2["timeout_sec"] == 120.0
    assert data2["deadline_sec"] == 120.0


def test_setup_preset_does_not_override_manual_tuning(monkeypatch, tmp_path):
    """F5：preset 只在「未配置 / 仍是内置默认值」时生效，不得覆盖用户手工调优。"""
    cfg_path = _isolate(monkeypatch, tmp_path)
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(json.dumps({"schema_version": 1, "timeout_sec": 45.0}), encoding="utf-8")
    args = _parse(["--ai-setup", "--preset", "ollama", "--model", "qwen2.5:7b", "--non-interactive"])
    assert ai_setup.run_ai_setup_mode(args) == 0
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert data["timeout_sec"] == 45.0
    assert data["reasoning_effort"] == "none"
    assert data["deadline_sec"] == 120.0


def test_cli_flag_ai_triage_llm_is_opt_in_only():
    """D5：--ai-triage-llm 是显式开启开关；默认不带该参数时必须为关闭。"""
    args = _parse(["--ai-triage"])
    assert getattr(args, "ai_triage", False) is True
    assert getattr(args, "ai_triage_llm", False) is False
    args2 = _parse(["--ai-triage-llm"])
    assert args2.ai_triage_llm is True


def test_presets_require_arguments(monkeypatch, tmp_path, capsys):
    _isolate(monkeypatch, tmp_path)
    assert ai_setup.run_ai_setup_mode(_parse(["--ai-setup", "--preset", "lmstudio", "--non-interactive"])) == 2
    assert ai_setup.run_ai_setup_mode(_parse(["--ai-setup", "--preset", "vllm", "--non-interactive"])) == 2
    assert ai_setup.run_ai_setup_mode(_parse(["--ai-setup", "--preset", "openai-compatible", "--non-interactive"])) == 2
    # vllm 显式 base-url + model 可写入
    code = ai_setup.run_ai_setup_mode(
        _parse(
            [
                "--ai-setup",
                "--preset",
                "vllm",
                "--base-url",
                "http://10.0.0.5:8000/v1",
                "--model",
                "qwen",
                "--non-interactive",
            ]
        )
    )
    assert code == 0
    cfg = resolve_ai_config(None, dict(os.environ), cwd=str(tmp_path), home=str(tmp_path))
    assert cfg.base_url == "http://10.0.0.5:8000/v1"
    assert cfg.model == "qwen"


def test_openai_compatible_from_env_reference(monkeypatch, tmp_path, capsys):
    cfg_path = _isolate(monkeypatch, tmp_path)
    monkeypatch.setenv("RUOYI_AI_API_KEY", "env-secret-xyz")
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
    assert "env-secret-xyz" not in text
    data = json.loads(text)
    assert data["profile"] == "fast"
    assert data["profiles"]["fast"]["api_key_env"] == "RUOYI_AI_API_KEY"
    assert "api_key_file" not in data["profiles"]["fast"]
    assert not (tmp_path / ".ruoyi-scan" / "ai.key").exists()
    out = capsys.readouterr().out
    assert "env-secret-xyz" not in out
    # 状态只显示 已配置，不泄露 Key 值
    assert ai_setup.run_ai_status_mode(_parse(["--ai-status"])) == 0
    status_out = capsys.readouterr().out
    assert "env-secret-xyz" not in status_out
    assert "Key：已配置" in status_out


def test_openai_compatible_writes_key_file_without_echo(monkeypatch, tmp_path, capsys):
    cfg_path = _isolate(monkeypatch, tmp_path)
    secret = "cli-key-should-never-print"
    args = _parse(
        [
            "--ai-setup",
            "--preset",
            "openai-compatible",
            "--base-url",
            "https://api.example.com/v1",
            "--model",
            "cloud-model",
            "--ai-api-key",
            secret,
            "--non-interactive",
        ]
    )
    assert ai_setup.run_ai_setup_mode(args) == 0
    out = capsys.readouterr().out
    assert secret not in out
    text = cfg_path.read_text(encoding="utf-8")
    assert secret not in text
    key_path = tmp_path / ".ruoyi-scan" / "ai.key"
    assert key_path.is_file()
    assert key_path.read_text(encoding="utf-8").strip() == secret
    data = json.loads(text)
    assert data["profiles"]["fast"]["api_key_file"] == str(key_path)
    if os.name == "posix":
        assert (key_path.stat().st_mode & 0o777) == 0o600
    cfg = resolve_ai_config(None, dict(os.environ), cwd=str(tmp_path), home=str(tmp_path))
    assert cfg.configured is True and cfg.api_key == secret and cfg.api_key_source == "api_key_file"
    assert secret not in json.dumps(cfg.provider_summary())


def test_setup_disable_keeps_config(monkeypatch, tmp_path, capsys):
    cfg_path = _isolate(monkeypatch, tmp_path)
    ai_setup.run_ai_setup_mode(_parse(["--ai-setup", "--preset", "ollama", "--model", "m", "--non-interactive"]))
    capsys.readouterr()
    code = ai_setup.run_ai_setup_mode(_parse(["--ai-setup", "--disable"]))
    assert code == 0
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert data["enabled"] is False
    assert data["profiles"]["local"]["base_url"].startswith("http://127.0.0.1:11434")
    assert data["features"]["triage"] is True
    assert ai_setup.run_ai_status_mode(_parse(["--ai-status"])) == 0
    out = capsys.readouterr().out
    assert "AI：未启用（配置已关闭）" in out
    assert "配置来源：" in out


def test_status_zero_config_and_corrupt(monkeypatch, tmp_path, capsys):
    cfg_path = _isolate(monkeypatch, tmp_path)
    assert ai_setup.run_ai_status_mode(_parse(["--ai-status"])) == 0
    out = capsys.readouterr().out
    assert "AI：未启用（零配置默认）" in out
    assert "Traceback" not in out

    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text("{broken json", encoding="utf-8")
    assert ai_setup.run_ai_status_mode(_parse(["--ai-status"])) == 0
    out2 = capsys.readouterr().out
    assert "配置解析错误" in out2
    assert "invalid_json" in out2
    assert "已按未配置处理" in out2
    assert "Traceback" not in out2


def test_status_configured_shows_sources(monkeypatch, tmp_path, capsys):
    _isolate(monkeypatch, tmp_path)
    ai_setup.run_ai_setup_mode(
        _parse(["--ai-setup", "--preset", "ollama", "--model", "qwen2.5:7b", "--non-interactive"])
    )
    capsys.readouterr()
    assert ai_setup.run_ai_status_mode(_parse(["--ai-status"])) == 0
    out = capsys.readouterr().out
    assert "AI：已启用 · profile=local · model=qwen2.5:7b · data_level=redacted · source=用户配置" in out
    assert "配置来源：" in out
    assert "profile=用户配置" in out
    assert "Key：未配置" in out


def test_doctor_healthy_and_failure(monkeypatch, tmp_path, capsys):
    _isolate(monkeypatch, tmp_path)
    cfg_path = tmp_path / "explicit.json"
    with FakeLLMServer("ok") as srv:
        cfg_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "enabled": True,
                    "profile": "local",
                    "profiles": {"local": {"base_url": srv.base_url, "model": "mock-model"}},
                    "features": {"triage": True},
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        monkeypatch.setenv("RUOYI_AI_API_KEY", "doctor-secret")
        code = ai_setup.run_ai_doctor_mode(_parse(["--ai-doctor", "--ai-config", str(cfg_path)]))
        out = capsys.readouterr().out
        assert code == 0, out
        assert "连通性与模型响应正常" in out
        assert "doctor-secret" not in out
        assert len(srv.requests) == 1

    with FakeLLMServer("auth_error") as srv2:
        cfg_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "enabled": True,
                    "profile": "local",
                    "profiles": {"local": {"base_url": srv2.base_url, "model": "mock-model"}},
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        code2 = ai_setup.run_ai_doctor_mode(_parse(["--ai-doctor", "--ai-config", str(cfg_path)]))
        out2 = capsys.readouterr().out
        assert code2 == 1
        assert "auth_error" in out2
        assert "Traceback" not in out2
        assert "doctor-secret" not in out2

    # 思考型模型：max_tokens 过大会先耗尽 reasoning 导致 content 为空；doctor 需给足 token 并校验非空
    with FakeLLMServer("thinking_small_tokens") as srv3:
        cfg_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "enabled": True,
                    "profile": "local",
                    "profiles": {"local": {"base_url": srv3.base_url, "model": "mock-model"}},
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        code_thinking = ai_setup.run_ai_doctor_mode(_parse(["--ai-doctor", "--ai-config", str(cfg_path)]))
        out_thinking = capsys.readouterr().out
        assert code_thinking == 0, out_thinking
        assert "连通性与模型响应正常" in out_thinking
        assert srv3.requests[0]["json"]["max_tokens"] >= 64

    # 空内容（200 但 content 为空）不得误报可用
    with FakeLLMServer("empty") as srv4:
        cfg_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "enabled": True,
                    "profile": "local",
                    "profiles": {"local": {"base_url": srv4.base_url, "model": "mock-model"}},
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        code_empty = ai_setup.run_ai_doctor_mode(_parse(["--ai-doctor", "--ai-config", str(cfg_path)]))
        out_empty = capsys.readouterr().out
        assert code_empty == 1
        assert "empty_output" in out_empty

    # 零配置 doctor 提示先配置
    code3 = ai_setup.run_ai_doctor_mode(_parse(["--ai-doctor"]))
    out3 = capsys.readouterr().out
    assert code3 == 1
    assert "未配置可用 provider" in out3
    assert "--ai-setup" in out3


def test_explicit_config_with_broken_json_doctor_no_traceback(monkeypatch, tmp_path, capsys):
    _isolate(monkeypatch, tmp_path)
    bad = tmp_path / "bad.json"
    bad.write_text("{oops", encoding="utf-8")
    code = ai_setup.run_ai_doctor_mode(_parse(["--ai-doctor", "--ai-config", str(bad)]))
    out = capsys.readouterr().out
    assert code == 1
    assert "invalid_json" in out
    assert "Traceback" not in out
