"""v2.9 内置 Agent 的轻量 AI 就绪探测（纯标准库，不 import 任何 `lib.ai_*`）。

为什么需要这一层
================
架构边界要求：**AI 未启用或未配置时，Agent 不 import 任何 `lib.ai_*`、不发请求、
不产生输出**。但「是否启用 / 是否配置」本身若不先判断，就只能 import
`lib.ai_config` 才知道——这违反零配置边界。

本模块按与 `lib/ai_config` 相同的分层优先级（用户配置 < 项目配置 < 环境变量 <
CLI）做一次轻量预判，足够判定「未启用 / 未配置 / 可能可用」：
- 明确不可用时直接返回，不加载任何 AI 模块；
- 只有预判「可用」时才由调用方懒加载 `lib.ai_bootstrap` 做权威解析并创建网关。
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Mapping, Optional
from urllib.parse import urlsplit

from config.ai_settings import PROFILE_NAMES

_PROFILE_FIELDS = ("base_url", "model", "api_key_env", "api_key_file", "provider")


@dataclass
class AgentAiGate:
    """Agent 使用前的 AI 就绪预判结果（不含任何密钥内容）。"""

    status: str  # ready / disabled / not_configured / unavailable
    reason: str
    enabled: bool
    configured: bool
    model: str = ""
    provider: str = "openai-compatible"
    profile: str = "local"

    @property
    def ready(self) -> bool:
        return self.status == "ready"


def _arg(args: Any, name: str, default: Any = None) -> Any:
    if args is None:
        return default
    if isinstance(args, Mapping):
        return args.get(name, default)
    return getattr(args, name, default)


def _parse_bool(raw: Any) -> Optional[bool]:
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, int) and raw in (0, 1):
        return bool(raw)
    if isinstance(raw, str):
        text = raw.strip().lower()
        if text in ("1", "true", "yes", "on"):
            return True
        if text in ("0", "false", "no", "off", ""):
            return False
    return None


def _expand_path(raw: str) -> Path:
    return Path(os.path.expandvars(os.path.expanduser(str(raw))))


def _user_config(home: Optional[str]) -> Path:
    base = Path(home).expanduser() if home else Path.home()
    return base / ".ruoyi-scan" / "ai.json"


def _project_config(cwd: Optional[str]) -> Path:
    return Path(cwd or os.getcwd()) / ".ruoyi-scan" / "ai.json"


def _read_json(path: Path) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _apply_file(
    path: Path,
    state: Dict[str, Any],
    profiles: Dict[str, Dict[str, str]],
    *,
    is_project: bool,
) -> None:
    data = _read_json(path)
    if data is None:
        return
    if isinstance(data.get("enabled"), bool):
        state["enabled"] = data["enabled"]
    if isinstance(data.get("profile"), str) and data["profile"] in PROFILE_NAMES:
        state["profile"] = data["profile"]
    pdata = data.get("profiles")
    if isinstance(pdata, dict):
        for pname, pconf in pdata.items():
            if not isinstance(pname, str) or not isinstance(pconf, dict):
                continue
            merged = dict(profiles.get(pname, {}))
            for fname in _PROFILE_FIELDS:
                if fname not in pconf or pconf[fname] is None:
                    continue
                if is_project and fname in ("api_key", "api_key_file"):
                    continue
                merged[fname] = str(pconf[fname])
            profiles[pname] = merged


def _key_file_present(raw: str) -> bool:
    try:
        path = _expand_path(raw)
        return path.is_file() and path.stat().st_size > 0
    except OSError:
        return False


def _url_valid(url: str) -> bool:
    try:
        parts = urlsplit(str(url or "").strip())
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.hostname)


def _is_loopback(url: str) -> bool:
    try:
        parts = urlsplit(str(url or "").strip())
    except ValueError:
        return False
    return (parts.hostname or "").lower() in ("127.0.0.1", "localhost", "::1")


def peek_agent_ai_status(
    cli_args: Any = None,
    environ: Optional[Mapping[str, str]] = None,
    *,
    cwd: Optional[str] = None,
    home: Optional[str] = None,
) -> AgentAiGate:
    """不加载任何 `lib.ai_*`，预判 Agent 可用的 AI 状态。"""
    env = dict(os.environ if environ is None else environ)
    hard_disabled = bool(_arg(cli_args, "ai_disabled", False))
    env_disabled = _parse_bool(env.get("RUOYI_AI_DISABLED"))
    if env_disabled:
        hard_disabled = True

    state: Dict[str, Any] = {"enabled": False, "profile": "local"}
    profiles: Dict[str, Dict[str, str]] = {}
    explicit_raw = _arg(cli_args, "ai_config") or env.get("RUOYI_SCAN_AI_CONFIG", "")
    if explicit_raw:
        _apply_file(_expand_path(str(explicit_raw)), state, profiles, is_project=False)
    else:
        _apply_file(_user_config(home), state, profiles, is_project=False)
        _apply_file(_project_config(cwd), state, profiles, is_project=True)

    enabled_env = _parse_bool(env.get("RUOYI_AI_ENABLED"))
    if enabled_env is not None:
        state["enabled"] = enabled_env
    env_profile = env.get("RUOYI_AI_PROFILE")
    if env_profile in PROFILE_NAMES:
        state["profile"] = env_profile
    cli_profile = _arg(cli_args, "ai_provider_profile")
    if cli_profile in PROFILE_NAMES:
        state["profile"] = cli_profile

    active = state["profile"] if state["profile"] in PROFILE_NAMES else "local"
    pconf = profiles.get(active, {})
    base_url = str(_arg(cli_args, "ai_base_url") or env.get("RUOYI_AI_BASE_URL") or pconf.get("base_url", "")).strip()
    model = str(_arg(cli_args, "ai_model") or env.get("RUOYI_AI_MODEL") or pconf.get("model", "")).strip()
    provider = pconf.get("provider", "openai-compatible") or "openai-compatible"
    enabled = bool(state["enabled"])

    if hard_disabled:
        return AgentAiGate("disabled", "disabled_by_kill_switch", False, False, model, provider, active)
    if not base_url or not model:
        return AgentAiGate("not_configured", "not_configured", enabled, False, model, provider, active)
    if not _url_valid(base_url):
        return AgentAiGate("not_configured", "invalid_config", enabled, False, model, provider, active)

    key = str(_arg(cli_args, "ai_api_key") or env.get("RUOYI_AI_API_KEY") or "").strip()
    if not key and pconf.get("api_key_env"):
        key = str(env.get(str(pconf["api_key_env"]), "") or "").strip()
    if not key and pconf.get("api_key_file") and _key_file_present(str(pconf["api_key_file"])):
        key = "present"
    if not key and env.get("RUOYI_AI_KEY_FILE") and _key_file_present(str(env["RUOYI_AI_KEY_FILE"])):
        key = "present"
    if not _is_loopback(base_url) and not key:
        return AgentAiGate("not_configured", "missing_key", enabled, False, model, provider, active)
    if not enabled:
        return AgentAiGate("disabled", "disabled_by_config", False, True, model, provider, active)
    return AgentAiGate("ready", "", True, True, model, provider, active)


def status_hint(gate: AgentAiGate) -> str:
    """面向桌面端/CLI 的一句话状态说明。"""
    if gate.ready:
        return "已启用（%s · %s）" % (gate.provider, gate.model)
    if gate.reason == "disabled_by_kill_switch":
        return "未启用（可选）：AI 已被 kill switch 强制关闭"
    if gate.reason in ("not_configured", "missing_key", "invalid_config"):
        return "未启用（可选）：AI 未配置完成，可运行 --ai-setup 启用"
    if gate.reason == "unavailable":
        return "未启用（可选）：AI 依赖不可用"
    return "未启用（可选）：AI 默认关闭，可运行 --ai-setup 启用"


__all__ = ["AgentAiGate", "peek_agent_ai_status", "status_hint"]
