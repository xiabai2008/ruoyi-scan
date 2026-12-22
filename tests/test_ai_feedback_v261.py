# v2.6.1 修复用户体验实测报告 BUG-01..05：
# 降级提示不再假成功 / 模板原因按真实 reason 渲染 / 非 ollama 预设放宽超时 /
# 显式 --ai-config 错误可见 / kill switch 文案不再引导 --ai-setup / --ai-verbose 生效

import json
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cli.reporting import _run_report_postprocess
from config.ai_settings import DEFAULT_DEADLINE_SEC, PRESETS
from lib import ai_render, ai_setup
from lib.ai_config import resolve_ai_config
from lib.ai_report import _template_summary
from main import build_parser
from tests.fake_llm_server import FakeLLMServer


@pytest.fixture(autouse=True)
def _verbose_emit(monkeypatch):
    import lib.output as output_mod

    monkeypatch.setattr(output_mod, "_quiet", False)


def _clear_ai_env(monkeypatch, tmp_path):
    for key in list(os.environ):
        if key.startswith("RUOYI_AI_") or key in ("RUOYI_SCAN_AI_CONFIG",):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))


def _report_dict():
    return {
        "target": "http://target/",
        "scan_time": "2026-12-22 10:00:00",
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


class _Builder:
    def __init__(self):
        self._d = _report_dict()

    def to_dict(self):
        return self._d


def _args(report_dir, **extra):
    base = dict(
        report=str(report_dir),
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
        _task_id="t-v261",
    )
    base.update(extra)
    return SimpleNamespace(**base)


def _enable_fake_server(monkeypatch, tmp_path, srv, **env_extra):
    monkeypatch.setenv("RUOYI_AI_ENABLED", "1")
    monkeypatch.setenv("RUOYI_AI_BASE_URL", srv.base_url)
    monkeypatch.setenv("RUOYI_AI_MODEL", "mock-model")
    monkeypatch.setenv("RUOYI_AI_PROFILE", "local")
    monkeypatch.setenv("RUOYI_AI_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    for key, val in env_extra.items():
        monkeypatch.setenv(key, val)


def test_bug01_bug02_not_configured_report_and_embed_do_not_claim_success(monkeypatch, tmp_path, capsys):
    import lib.output as output_mod

    monkeypatch.setattr(output_mod, "_quiet", False)
    _clear_ai_env(monkeypatch, tmp_path)
    out_dir = tmp_path / "unconfigured"
    args = _args(out_dir, ai_report="zh", ai_embed=True)
    _run_report_postprocess(args, _Builder())
    out = capsys.readouterr().out

    # BUG-01：降级时不得打印绿色「已生成」成功行
    assert "AI 分析已生成" not in out
    assert "AI 增强版报告已生成" not in out
    assert "AI 分析不可用（status=not_configured，reason=not_configured）" in out
    assert "增强版报告使用模板/规则内容" in out
    # BUG-05：普通未配置仍保留原提示
    assert "AI 未启用，已使用规则/模板模式" in out

    md = (out_dir / "report.analysis.zh.md").read_text(encoding="utf-8")
    # BUG-02：模板说明按真实 reason 渲染，不再固定写「未配置 LLM API Key」
    assert "未配置 LLM API Key" not in md
    assert "reason=not_configured" in md
    assert "未配置 AI" in md
    env = ai_render.read_sidecar(str(out_dir))
    assert env["status"] == "not_configured"


def test_bug01_ready_report_still_prints_success(monkeypatch, tmp_path, capsys):
    import lib.output as output_mod

    monkeypatch.setattr(output_mod, "_quiet", False)
    _clear_ai_env(monkeypatch, tmp_path)
    with FakeLLMServer("ok") as srv:
        _enable_fake_server(monkeypatch, tmp_path, srv)
        out_dir = tmp_path / "ready"
        args = _args(out_dir, ai_report="zh", ai_embed=True)
        _run_report_postprocess(args, _Builder())
        out = capsys.readouterr().out
        assert "AI 分析已生成" in out
        assert "AI 增强版报告已生成" in out
        assert "AI 分析不可用" not in out
        env = ai_render.read_sidecar(str(out_dir))
        assert env["status"] == "ready"
        md = (out_dir / "report.analysis.zh.md").read_text(encoding="utf-8")
        assert "# AI 分析（v2）" in md


def test_bug02_fallback_reason_rendered_in_template_and_verbose_line(monkeypatch, tmp_path, capsys):
    import lib.output as output_mod

    monkeypatch.setattr(output_mod, "_quiet", False)
    _clear_ai_env(monkeypatch, tmp_path)
    with FakeLLMServer("invalid_json") as srv:
        _enable_fake_server(monkeypatch, tmp_path, srv)
        out_dir = tmp_path / "fallback"
        args = _args(out_dir, ai_report="zh", ai_verbose=True)
        _run_report_postprocess(args, _Builder())
        out = capsys.readouterr().out
        assert "AI 分析已生成" not in out
        assert "AI 分析不可用（status=fallback，reason=invalid_output）" in out
        # --ai-verbose 真正输出回退详情（不再是死旗标）
        assert "AI 回退详情：status=fallback reason=invalid_output" in out
        md = (out_dir / "report.analysis.zh.md").read_text(encoding="utf-8")
        assert "reason=invalid_output" in md
        assert "模型输出未通过本地校验" in md
        assert "未配置 LLM API Key" not in md


def test_bug02_verbose_off_has_no_extra_line(monkeypatch, tmp_path, capsys):
    import lib.output as output_mod

    monkeypatch.setattr(output_mod, "_quiet", False)
    _clear_ai_env(monkeypatch, tmp_path)
    out_dir = tmp_path / "no_verbose"
    args = _args(out_dir, ai_report="zh", ai_verbose=False)
    _run_report_postprocess(args, _Builder())
    out = capsys.readouterr().out
    assert "AI 回退详情" not in out


def test_bug02_template_summary_reason_mapping_zh_en():
    zh = _template_summary(_report_dict(), "zh", status="fallback", reason="timeout")
    assert "模型调用超时" in zh and "reason=timeout" in zh
    assert "未配置 LLM API Key" not in zh
    en = _template_summary(_report_dict(), "en", status="fallback", reason="auth_error")
    assert "API key authentication failed" in en and "reason=auth_error" in en
    assert "no LLM API Key configured" not in en
    # 空报告：status=ready 且无 reason，不误导为配置问题
    empty = _template_summary(_report_dict(), "zh", status="ready", reason=None)
    assert "未调用 LLM" in empty
    assert "未配置 LLM API Key" not in empty


def test_bug05_kill_switch_hint_does_not_promote_ai_setup(monkeypatch, tmp_path, capsys):
    import lib.output as output_mod

    monkeypatch.setattr(output_mod, "_quiet", False)
    _clear_ai_env(monkeypatch, tmp_path)
    out_dir = tmp_path / "disabled"
    args = _args(out_dir, ai_report="zh", ai_disabled=True)
    _run_report_postprocess(args, _Builder())
    out = capsys.readouterr().out
    assert "AI 已被强制关闭（--ai-disabled / RUOYI_AI_DISABLED）" in out
    assert "需要 AI 可运行 --ai-setup" not in out
    assert "AI 分析已生成" not in out
    env = ai_render.read_sidecar(str(out_dir))
    assert env["status"] == "disabled"
    assert env["reason"] == "disabled_by_kill_switch"
    md = (out_dir / "report.analysis.zh.md").read_text(encoding="utf-8")
    assert "disabled_by_kill_switch" in md


def test_bug04_explicit_config_missing_and_corrupt_are_visible(monkeypatch, tmp_path, capsys):
    import lib.output as output_mod

    monkeypatch.setattr(output_mod, "_quiet", False)
    _clear_ai_env(monkeypatch, tmp_path)

    missing = tmp_path / "does_not_exist.json"
    out_dir = tmp_path / "missing_cfg"
    args = _args(out_dir, ai_report="zh", ai_config=str(missing))
    _run_report_postprocess(args, _Builder())
    out = capsys.readouterr().out
    assert "AI 配置加载失败" in out
    assert "config_not_found" in out
    assert str(missing) in out
    assert "AI 分析已生成" not in out
    env = ai_render.read_sidecar(str(out_dir))
    assert env["reason"] == "invalid_config"
    md = (out_dir / "report.analysis.zh.md").read_text(encoding="utf-8")
    assert "invalid_config" in md

    bad = tmp_path / "bad.json"
    bad.write_text("{broken", encoding="utf-8")
    out_dir2 = tmp_path / "bad_cfg"
    args2 = _args(out_dir2, ai_report="zh", ai_config=str(bad))
    _run_report_postprocess(args2, _Builder())
    out2 = capsys.readouterr().out
    assert "AI 配置加载失败" in out2
    assert "invalid_json" in out2
    assert str(bad) in out2
    env2 = ai_render.read_sidecar(str(out_dir2))
    assert env2["status"] == "not_configured"
    assert env2["reason"] == "invalid_config"


def test_bug01_strict_exit_reports_reason_after_degraded_line(monkeypatch, tmp_path, capsys):
    import lib.output as output_mod

    monkeypatch.setattr(output_mod, "_quiet", False)
    _clear_ai_env(monkeypatch, tmp_path)
    out_dir = tmp_path / "strict"
    args = _args(out_dir, ai_report="zh", ai_strict=True)
    with pytest.raises(SystemExit) as exc:
        _run_report_postprocess(args, _Builder())
    assert exc.value.code == 3
    out = capsys.readouterr().out
    assert "AI 分析不可用" in out
    assert "AI 分析已生成" not in out
    assert "status=not_configured" in out and "reason=not_configured" in out


def test_bug03_all_presets_declare_timeout_and_deadline(monkeypatch, tmp_path, capsys):
    for name in ("lmstudio", "vllm", "openai-compatible"):
        preset = PRESETS[name]
        assert preset["timeout_sec"] == 120.0
        assert preset["deadline_sec"] == 120.0
        assert preset.get("hint")
    assert PRESETS["lmstudio"]["reasoning_effort"] == "none"
    assert PRESETS["vllm"]["reasoning_effort"] == "none"
    # 云端兼容端点不强制发送 reasoning_effort（部分端点会拒绝未知字段）
    assert "reasoning_effort" not in PRESETS["openai-compatible"]
    assert DEFAULT_DEADLINE_SEC == 120.0

    _clear_ai_env(monkeypatch, tmp_path)
    cfg_path = tmp_path / ".ruoyi-scan" / "ai.json"
    args = build_parser().parse_args(
        [
            "--ai-setup",
            "--preset",
            "lmstudio",
            "--model",
            "local-thinking-model",
            "--non-interactive",
        ]
    )
    assert ai_setup.run_ai_setup_mode(args) == 0
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert data["reasoning_effort"] == "none"
    assert data["timeout_sec"] == 120.0
    assert data["deadline_sec"] == 120.0
    out = capsys.readouterr().out
    assert "reasoning_effort=none" in out
    assert "deadline_sec=120.0" in out
    cfg = resolve_ai_config(None, dict(os.environ), cwd=str(tmp_path), home=str(tmp_path))
    assert cfg.timeout_sec == 120.0 and cfg.deadline_sec == 120.0 and cfg.reasoning_effort == "none"

    # 手写配置只写 base_url/model：不再回落到 20s deadline
    raw = tmp_path / "hand.json"
    raw.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "enabled": True,
                "profiles": {"local": {"base_url": "http://127.0.0.1:11434/v1", "model": "m"}},
            }
        ),
        encoding="utf-8",
    )
    cfg2 = resolve_ai_config(None, dict(os.environ), cwd=str(tmp_path), home=str(tmp_path))
    assert cfg2.deadline_sec == 120.0
    cfg_hand = resolve_ai_config(
        SimpleNamespace(ai_config=str(raw)), dict(os.environ), cwd=str(tmp_path), home=str(tmp_path)
    )
    assert cfg_hand.deadline_sec == 120.0


def test_bug03_openai_compatible_setup_writes_timeout_without_reasoning_effort(monkeypatch, tmp_path, capsys):
    _clear_ai_env(monkeypatch, tmp_path)
    monkeypatch.setenv("RUOYI_AI_API_KEY", "dummy-key-for-setup")
    args = build_parser().parse_args(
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
    data = json.loads((tmp_path / ".ruoyi-scan" / "ai.json").read_text(encoding="utf-8"))
    assert data["timeout_sec"] == 120.0
    assert data["deadline_sec"] == 120.0
    assert "reasoning_effort" not in data
    out = capsys.readouterr().out
    assert "timeout_sec=120.0" in out and "deadline_sec=120.0" in out
    assert "dummy-key-for-setup" not in out
