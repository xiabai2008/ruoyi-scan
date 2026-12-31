# v2.8 桌面端一键配置：供应商目录（引擎真实支持的协议与端点）

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config.ai_providers import (
    API_FORMAT_ANTHROPIC,
    API_FORMAT_OPENAI,
    API_FORMATS,
    PROVIDER_GROUPS,
    PROVIDERS,
    get_provider,
    provider_catalog,
)
from config.ai_settings import PROFILE_NAMES
from lib.ai_config import resolve_ai_config, update_user_profile_fields
from lib.ai_gateway import AIGateway


def test_every_catalog_entry_is_self_consistent():
    for pid, item in PROVIDERS.items():
        assert item.get("label"), pid
        assert item.get("group") in PROVIDER_GROUPS, pid
        assert item.get("api_format") in API_FORMATS, pid
        assert item.get("profile") in PROFILE_NAMES, pid
        assert isinstance(item.get("needs_key"), bool), pid
        assert isinstance(item.get("models"), list), pid
        if pid == "custom":
            # 自定义项刻意留空端点/模型，由用户自己填
            assert item.get("base_url") == ""
            continue
        assert str(item.get("base_url", "")).startswith("http"), pid
        assert item.get("source"), pid
        if item.get("needs_key"):
            assert item.get("default_model"), pid


def test_catalog_only_lists_protocols_the_engine_implements():
    """清单里出现的协议，引擎必须真的实现了（防止「选了却用不了」）。"""
    formats = {item["api_format"] for item in PROVIDERS.values()}
    assert formats == {API_FORMAT_OPENAI, API_FORMAT_ANTHROPIC}
    assert API_FORMAT_OPENAI in API_FORMATS and API_FORMAT_ANTHROPIC in API_FORMATS
    # 引擎确实有这两条分支
    assert hasattr(AIGateway, "_build_anthropic_request")
    assert hasattr(AIGateway, "_parse_anthropic_success")
    assert hasattr(AIGateway, "_anthropic_endpoints")


def test_provider_catalog_keeps_group_order_and_has_no_secrets():
    catalog = provider_catalog()
    assert catalog, "目录不能为空"
    groups = [item["group"] for item in catalog]
    assert groups == sorted(groups, key=lambda g: PROVIDER_GROUPS.index(g))
    for item in catalog:
        assert "api_key" not in item
        assert "secret" not in item
        assert "token" not in item
        assert item["id"] in PROVIDERS


def test_get_provider_returns_copy_not_shared_state():
    item = get_provider("deepseek")
    item["models"].append("mutated")
    assert "mutated" not in PROVIDERS["deepseek"]["models"]
    assert get_provider("__not_exist__") == {}


def test_cli_accepts_vendor_presets_and_rejects_unknown():
    import main as main_mod

    parser = main_mod.build_parser()
    args = parser.parse_args(["--ai-setup", "--preset", "deepseek", "--non-interactive"])
    assert args.ai_preset == "deepseek"
    with pytest.raises(SystemExit):
        parser.parse_args(["--ai-setup", "--preset", "__no_such_preset__", "--non-interactive"])


def test_profile_api_format_round_trips_through_config(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    update_user_profile_fields(
        "fast",
        {
            "base_url": "https://api.deepseek.com/v1",
            "model": "deepseek-chat",
            "provider": "deepseek",
            "api_format": "openai",
        },
    )
    cfg = resolve_ai_config(None, {}, cwd=str(tmp_path), home=str(tmp_path))
    assert cfg.api_format == "openai"
    assert cfg.provider == "deepseek"
    assert cfg.base_url == "https://api.deepseek.com/v1"
    assert cfg.model == "deepseek-chat"


def test_profile_api_format_anthropic_is_resolved(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    update_user_profile_fields(
        "fast",
        {
            "base_url": "https://open.bigmodel.cn/api/anthropic",
            "model": "glm-4.6",
            "provider": "zhipu-anthropic",
            "api_format": "anthropic",
        },
    )
    cfg = resolve_ai_config(None, {}, cwd=str(tmp_path), home=str(tmp_path))
    assert cfg.api_format == "anthropic"
    assert cfg.provider == "zhipu-anthropic"


def test_unknown_api_format_is_ignored_with_warning(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    path = tmp_path / ".ruoyi-scan" / "ai.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        '{"schema_version":1,"profile":"fast","profiles":{"fast":{"base_url":"https://x.example/v1",'
        '"model":"m","api_format":"grpc"}}}',
        encoding="utf-8",
    )
    cfg = resolve_ai_config(None, {}, cwd=str(tmp_path), home=str(tmp_path))
    assert cfg.api_format == "openai"
    assert any("api_format" in str(w) for w in cfg.parse_errors)
