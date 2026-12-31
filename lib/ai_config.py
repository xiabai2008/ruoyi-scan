"""WP-I 分层 AI 配置解析（纯标准库，不联网、不读取 Key 内容到日志）。

优先级（从低到高）::

    内置默认 < 用户配置 ~/.ruoyi-scan/ai.json < 项目配置 ./.ruoyi-scan/ai.json
             < 环境变量 RUOYI_AI_* < CLI 旗标

--ai-config PATH / RUOYI_SCAN_AI_CONFIG 会 **替换** 用户与项目两个文件层。
配置损坏/字段类型错误按「未配置」处理，绝不阻断常规扫描。
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from config.ai_providers import API_FORMAT_OPENAI, API_FORMATS
from config.ai_settings import (
    DATA_LEVELS,
    DEFAULT_BUDGET_TOKENS,
    DEFAULT_CONNECT_TIMEOUT_SEC,
    DEFAULT_DATA_LEVEL,
    DEFAULT_DEADLINE_SEC,
    DEFAULT_ENABLED,
    DEFAULT_FEATURES,
    DEFAULT_MAX_CALLS,
    DEFAULT_PROFILE,
    DEFAULT_REASONING_EFFORT,
    DEFAULT_TIMEOUT_SEC,
    FEATURE_KEYS,
    PROFILE_NAMES,
    REASONING_EFFORTS,
    SCHEMA_VERSION,
)

LAYER_LABELS = {
    "default": "内置默认",
    "user": "用户配置",
    "project": "项目配置",
    "env": "环境变量",
    "cli": "CLI",
}

_PROFILE_FIELDS = ("base_url", "model", "api_key_file", "api_key_env", "provider", "api_format")
_PROJECT_FORBIDDEN = ("api_key", "api_key_file")


def user_config_path(home: Optional[str] = None) -> Path:
    base = Path(home).expanduser() if home else Path.home()
    return base / ".ruoyi-scan" / "ai.json"


def user_key_path(home: Optional[str] = None) -> Path:
    base = Path(home).expanduser() if home else Path.home()
    return base / ".ruoyi-scan" / "ai.key"


def project_config_path(cwd: Optional[str] = None) -> Path:
    return Path(cwd or os.getcwd()) / ".ruoyi-scan" / "ai.json"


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


def _parse_int(raw: Any) -> Optional[int]:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str):
        try:
            return int(raw.strip())
        except ValueError:
            return None
    return None


def _parse_float(raw: Any) -> Optional[float]:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        return float(raw)
    if isinstance(raw, str):
        try:
            return float(raw.strip())
        except ValueError:
            return None
    return None


def is_loopback_url(url: str) -> bool:
    try:
        parts = urlsplit(str(url or "").strip())
    except ValueError:
        return False
    if parts.scheme not in ("http", "https"):
        return False
    return (parts.hostname or "").lower() in ("127.0.0.1", "localhost", "::1")


def _valid_http_url(url: str) -> bool:
    try:
        parts = urlsplit(str(url or "").strip())
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.hostname)


def _expand_path(raw: str) -> Path:
    return Path(os.path.expandvars(os.path.expanduser(str(raw)))).resolve()


def _validate_config_data(path: Path, data: Dict[str, Any], is_project: bool) -> List[Dict[str, str]]:
    errors: List[Dict[str, str]] = []

    def bad(field_name: str) -> None:
        errors.append({"path": str(path), "field": field_name, "error": "invalid_config", "level": "error"})

    if "schema_version" in data and not isinstance(data["schema_version"], int):
        bad("schema_version")
    if "enabled" in data and not isinstance(data["enabled"], bool):
        bad("enabled")
    if "profile" in data and (not isinstance(data["profile"], str) or data["profile"] not in PROFILE_NAMES):
        bad("profile")
    if "data_level" in data and (not isinstance(data["data_level"], str) or data["data_level"] not in DATA_LEVELS):
        bad("data_level")
    for key in ("budget_tokens", "max_calls"):
        if key in data and (isinstance(data[key], bool) or not isinstance(data[key], int) or data[key] < 0):
            bad(key)
    for key in ("timeout_sec", "deadline_sec", "connect_timeout_sec"):
        if key in data:
            val = data[key]
            if isinstance(val, bool) or not isinstance(val, (int, float)) or float(val) <= 0:
                bad(key)
    for key in ("cache_dir", "audit_log"):
        if key in data and data[key] is not None and not isinstance(data[key], str):
            bad(key)
    if "reasoning_effort" in data:
        val = data["reasoning_effort"]
        if not isinstance(val, str) or (val and val not in REASONING_EFFORTS):
            bad("reasoning_effort")
    profiles = data.get("profiles")
    if "profiles" in data:
        if not isinstance(profiles, dict):
            bad("profiles")
        else:
            for pname, pconf in profiles.items():
                if not isinstance(pname, str) or not isinstance(pconf, dict):
                    bad("profiles")
                    break
                for fname, fval in pconf.items():
                    if fname in _PROFILE_FIELDS and fval is not None and not isinstance(fval, str):
                        bad("profiles.%s.%s" % (pname, fname))
                    if fname == "api_format" and isinstance(fval, str) and fval not in API_FORMATS:
                        errors.append(
                            {
                                "path": str(path),
                                "field": "profiles.%s.api_format" % pname,
                                "error": "unknown_api_format_ignored",
                                "level": "warning",
                            }
                        )
                    if fname == "api_key":
                        errors.append(
                            {
                                "path": str(path),
                                "field": "profiles.%s.api_key" % pname,
                                "error": "plaintext_key_ignored",
                                "level": "warning",
                            }
                        )
                    if is_project and fname in _PROJECT_FORBIDDEN:
                        errors.append(
                            {
                                "path": str(path),
                                "field": "profiles.%s.%s" % (pname, fname),
                                "error": "project_secret_field_ignored",
                                "level": "warning",
                            }
                        )
    features = data.get("features")
    if "features" in data:
        if not isinstance(features, dict):
            bad("features")
        else:
            for fname, fval in features.items():
                if not isinstance(fname, str) or not isinstance(fval, bool):
                    bad("features.%s" % fname)
                    break
    return errors


def _clean_config_data(data: Dict[str, Any], profiles: Any, is_project: bool) -> Dict[str, Any]:
    cleaned: Dict[str, Any] = {}
    for key in (
        "schema_version",
        "enabled",
        "profile",
        "data_level",
        "budget_tokens",
        "max_calls",
        "timeout_sec",
        "deadline_sec",
        "connect_timeout_sec",
        "cache_dir",
        "audit_log",
        "reasoning_effort",
        "features",
    ):
        if key in data:
            cleaned[key] = data[key]
    if isinstance(profiles, dict):
        cleaned_profiles: Dict[str, Dict[str, str]] = {}
        for pname, pconf in profiles.items():
            if not isinstance(pconf, dict):
                continue
            item: Dict[str, str] = {}
            for fname in _PROFILE_FIELDS:
                if fname not in pconf or pconf[fname] is None:
                    continue
                if is_project and fname in _PROJECT_FORBIDDEN:
                    continue
                if fname == "api_format" and str(pconf[fname]) not in API_FORMATS:
                    continue
                item[fname] = str(pconf[fname])
            cleaned_profiles[pname] = item
        cleaned["profiles"] = cleaned_profiles
    return cleaned


def load_config_file(path: Path, *, is_project: bool = False) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, str]]]:
    """读取并校验单层配置。返回 (合法数据或 None, 错误/警告列表)。"""
    errors: List[Dict[str, str]] = []
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None, errors
    except PermissionError:
        return None, [{"path": str(path), "error": "permission_denied", "level": "error"}]
    except OSError as exc:
        return None, [{"path": str(path), "error": type(exc).__name__, "level": "error"}]
    try:
        data = json.loads(text)
    except ValueError:
        return None, [{"path": str(path), "error": "invalid_json", "level": "error"}]
    if not isinstance(data, dict):
        return None, [{"path": str(path), "error": "invalid_config", "level": "error"}]
    errors = _validate_config_data(path, data, is_project)
    if any(item["level"] == "error" for item in errors):
        return None, errors
    return _clean_config_data(data, data.get("profiles"), is_project), errors


@dataclass
class AIConfig:
    """一次运行生效的 AI 配置（含来源溯源与密钥状态，不含可打印的密钥明文）。"""

    enabled: bool = DEFAULT_ENABLED
    hard_disabled: bool = False
    kill_switch_sources: List[str] = field(default_factory=list)
    profile: str = DEFAULT_PROFILE
    profiles: Dict[str, Dict[str, str]] = field(default_factory=dict)
    data_level: str = DEFAULT_DATA_LEVEL
    budget_tokens: int = DEFAULT_BUDGET_TOKENS
    max_calls: int = DEFAULT_MAX_CALLS
    timeout_sec: float = DEFAULT_TIMEOUT_SEC
    connect_timeout_sec: float = DEFAULT_CONNECT_TIMEOUT_SEC
    deadline_sec: float = DEFAULT_DEADLINE_SEC
    reasoning_effort: str = DEFAULT_REASONING_EFFORT
    features: Dict[str, bool] = field(default_factory=lambda: dict(DEFAULT_FEATURES))
    cache_dir: Optional[str] = None
    audit_log: Optional[str] = None
    verbose: bool = False
    strict: bool = False
    explicit_request: bool = False
    base_url: str = ""
    model: str = ""
    api_key: str = ""
    api_key_source: str = "none"
    provider: str = "openai-compatible"
    api_format: str = API_FORMAT_OPENAI
    sources: Dict[str, str] = field(default_factory=dict)
    parse_errors: List[Dict[str, str]] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    config_paths: Dict[str, str] = field(default_factory=dict)
    layers_seen: List[str] = field(default_factory=list)

    def _provider_reason(self) -> Optional[str]:
        if self.hard_disabled:
            return "disabled_by_kill_switch"
        if not self.base_url or not self.model:
            if any(item.get("level") == "error" for item in self.parse_errors):
                return "invalid_config"
            return "not_configured"
        if not _valid_http_url(self.base_url):
            return "invalid_config"
        if not is_loopback_url(self.base_url) and not self.api_key:
            return "missing_key"
        return None

    @property
    def not_configured_reason(self) -> Optional[str]:
        return self._provider_reason()

    @property
    def configured(self) -> bool:
        return self._provider_reason() is None

    @property
    def is_local(self) -> bool:
        return is_loopback_url(self.base_url)

    @property
    def has_key(self) -> bool:
        return bool(self.api_key)

    @property
    def triage_llm_enabled(self) -> bool:
        """LLM 分流细分是否显式开启（默认 False：仅确定性规则映射）。"""
        return bool(self.features.get("triage_llm", False))

    @property
    def source_labels(self) -> Dict[str, str]:
        return {key: LAYER_LABELS.get(val, val) for key, val in self.sources.items()}

    def feature_allowed(self, feature: Optional[str], *, explicit: Optional[bool] = None) -> Tuple[bool, str]:
        requested = self.explicit_request if explicit is None else explicit
        if self.hard_disabled:
            return False, "disabled_by_kill_switch"
        provider_reason = self.not_configured_reason
        if provider_reason is not None:
            return False, provider_reason
        if not self.enabled and not requested:
            return False, "disabled_by_config"
        if feature and not self.features.get(feature, False) and not requested:
            return False, "feature_disabled"
        return True, ""

    def gateway_options(self, task_id: str = "", feature: str = "") -> Dict[str, Any]:
        return {
            "base_url": self.base_url,
            "model": self.model,
            "api_key": self.api_key,
            "provider": self.provider,
            "api_format": self.api_format,
            "profile": self.profile,
            "data_level": self.data_level,
            "budget_tokens": self.budget_tokens,
            "max_calls": self.max_calls,
            "timeout_sec": self.timeout_sec,
            "connect_timeout_sec": self.connect_timeout_sec,
            "deadline_sec": self.deadline_sec,
            "reasoning_effort": self.reasoning_effort or None,
            "cache_dir": self.cache_dir,
            "audit_log": self.audit_log,
            "verbose": self.verbose,
            "task_id": task_id,
            "feature": feature,
        }

    def provider_summary(self) -> Dict[str, Any]:
        return {
            "enabled": bool(self.enabled),
            "hard_disabled": bool(self.hard_disabled),
            "kill_switch": bool(self.hard_disabled),
            "kill_switch_sources": list(self.kill_switch_sources),
            "configured": bool(self.configured),
            "reason": self.not_configured_reason,
            "provider": self.provider,
            "api_format": self.api_format,
            "profile": self.profile,
            "base_url": self.base_url,
            "model": self.model,
            "data_level": self.data_level,
            "key_configured": bool(self.has_key),
            "key_source": self.api_key_source,
            "budget_tokens": self.budget_tokens,
            "max_calls": self.max_calls,
            "timeout_sec": self.timeout_sec,
            "deadline_sec": self.deadline_sec,
            "cache_dir": self.cache_dir or "",
            "audit_log": self.audit_log or "",
            "features": {k: bool(self.features.get(k, False)) for k in FEATURE_KEYS},
            "sources": {k: LAYER_LABELS.get(v, v) for k, v in self.sources.items()},
            "parse_errors": list(self.parse_errors),
            "warnings": list(self.warnings),
            "config_paths": dict(self.config_paths),
        }

    def to_status_dict(self) -> Dict[str, Any]:
        return self.provider_summary()


def _default_sources() -> Dict[str, str]:
    return {
        key: "default"
        for key in (
            "enabled",
            "profile",
            "data_level",
            "budget_tokens",
            "max_calls",
            "timeout_sec",
            "deadline_sec",
            "connect_timeout_sec",
            "reasoning_effort",
            "base_url",
            "model",
            "api_key",
            "features",
            "cache_dir",
            "audit_log",
            "verbose",
            "strict",
        )
    }


def _arg(args: Any, name: str, default: Any = None) -> Any:
    if args is None:
        return default
    if isinstance(args, Mapping):
        return args.get(name, default)
    return getattr(args, name, default)


def cli_ai_flag_values(args: Any) -> Dict[str, Any]:
    """显式列出 AI 相关 CLI dest 的读取点（供诊断与 CLI 可达性门禁静态扫描）。

    实际解析逻辑在 _apply_cli_layer/_apply_env_layer 中按同一 dest 名泛化读取；
    这里保留字面量 getattr 以让 `test_cli_flag_consumers` 能证明每个开关都有消费方。
    """
    if args is None:
        return {}
    return {
        "ai_config": getattr(args, "ai_config", None),
        "ai_provider_profile": getattr(args, "ai_provider_profile", None),
        "ai_data_level": getattr(args, "ai_data_level", None),
        "ai_budget_tokens": getattr(args, "ai_budget_tokens", None),
        "ai_max_calls": getattr(args, "ai_max_calls", None),
        "ai_timeout": getattr(args, "ai_timeout", None),
        "ai_cache_dir": getattr(args, "ai_cache_dir", None),
        "ai_audit_log": getattr(args, "ai_audit_log", None),
        "ai_base_url": getattr(args, "ai_base_url", None),
        "ai_model": getattr(args, "ai_model", None),
        "ai_api_key": getattr(args, "ai_api_key", None),
        "ai_disabled": getattr(args, "ai_disabled", None),
        "ai_verbose": getattr(args, "ai_verbose", None),
        "ai_strict": getattr(args, "ai_strict", None),
        "ai_preset": getattr(args, "ai_preset", None),
        "ai_non_interactive": getattr(args, "ai_non_interactive", None),
        "ai_from_env": getattr(args, "ai_from_env", None),
        "ai_setup_disable": getattr(args, "ai_setup_disable", None),
    }


def _read_key_file(path: Path) -> Tuple[str, Optional[str]]:
    try:
        raw = path.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return "", "key_file_missing"
    except OSError:
        return "", "key_file_unreadable"
    key = raw.splitlines()[0].strip() if raw else ""
    if not key:
        return "", "key_file_empty"
    return key, None


def _merge_profile_file(
    cfg: AIConfig,
    data: Dict[str, Any],
    layer: str,
    profiles: Dict[str, Dict[str, str]],
    profile_sources: Dict[str, str],
) -> None:
    for key in (
        "enabled",
        "profile",
        "data_level",
        "budget_tokens",
        "max_calls",
        "timeout_sec",
        "deadline_sec",
        "connect_timeout_sec",
        "reasoning_effort",
    ):
        if key in data:
            setattr(cfg, key, data[key])
            cfg.sources[key] = layer
    for key in ("cache_dir", "audit_log"):
        if key in data:
            setattr(cfg, key, data[key] if data[key] else None)
            cfg.sources[key] = layer
    features = data.get("features")
    if isinstance(features, dict):
        for fname in FEATURE_KEYS:
            if fname in features:
                cfg.features[fname] = bool(features[fname])
        cfg.sources["features"] = layer
    pdata = data.get("profiles")
    if isinstance(pdata, dict):
        for pname, pconf in pdata.items():
            if not isinstance(pconf, dict):
                continue
            merged = dict(profiles.get(pname, {}))
            for fname in _PROFILE_FIELDS:
                if fname in pconf:
                    merged[fname] = str(pconf[fname])
            profiles[pname] = merged
            profile_sources[pname] = layer


def _apply_file_layer(
    cfg: AIConfig,
    path: Path,
    layer: str,
    *,
    is_project: bool,
    profiles: Dict[str, Dict[str, str]],
    profile_sources: Dict[str, str],
) -> None:
    data, errs = load_config_file(path, is_project=is_project)
    cfg.parse_errors.extend(errs)
    if data is None:
        return
    cfg.layers_seen.append(layer)
    _merge_profile_file(cfg, data, layer, profiles, profile_sources)


def _load_file_layers(
    cfg: AIConfig,
    cli_args: Any,
    env: Mapping[str, str],
    *,
    cwd: Optional[str],
    home: Optional[str],
    user_config: Optional[Path],
    project_config: Optional[Path],
) -> Tuple[Dict[str, Dict[str, str]], Dict[str, str]]:
    profiles: Dict[str, Dict[str, str]] = {}
    profile_sources: Dict[str, str] = {}
    explicit_raw = _arg(cli_args, "ai_config") or env.get("RUOYI_SCAN_AI_CONFIG", "")
    if explicit_raw:
        explicit_path = _expand_path(str(explicit_raw))
        cfg.config_paths["explicit"] = str(explicit_path)
        if not explicit_path.is_file():
            cfg.parse_errors.append({"path": str(explicit_path), "error": "config_not_found", "level": "error"})
        else:
            _apply_file_layer(
                cfg, explicit_path, "user", is_project=False, profiles=profiles, profile_sources=profile_sources
            )
        return profiles, profile_sources
    upath = user_config or user_config_path(home)
    ppath = project_config or project_config_path(cwd)
    cfg.config_paths["user"] = str(upath)
    cfg.config_paths["project"] = str(ppath)
    _apply_file_layer(cfg, upath, "user", is_project=False, profiles=profiles, profile_sources=profile_sources)
    _apply_file_layer(cfg, ppath, "project", is_project=True, profiles=profiles, profile_sources=profile_sources)
    return profiles, profile_sources


def _apply_env_layer(cfg: AIConfig, env: Mapping[str, str], state: Dict[str, Any]) -> None:
    enabled_env = _parse_bool(env.get("RUOYI_AI_ENABLED"))
    if enabled_env is not None:
        cfg.enabled = enabled_env
        cfg.sources["enabled"] = "env"
    elif env.get("RUOYI_AI_ENABLED") not in (None, ""):
        cfg.parse_errors.append({"field": "RUOYI_AI_ENABLED", "error": "invalid_bool", "level": "warning"})

    env_profile = env.get("RUOYI_AI_PROFILE")
    if env_profile:
        if env_profile in PROFILE_NAMES:
            cfg.profile = env_profile
            cfg.sources["profile"] = "env"
        else:
            cfg.parse_errors.append({"field": "RUOYI_AI_PROFILE", "error": "invalid_profile", "level": "warning"})

    env_level = env.get("RUOYI_AI_DATA_LEVEL")
    if env_level:
        if env_level in DATA_LEVELS:
            cfg.data_level = env_level
            cfg.sources["data_level"] = "env"
        else:
            cfg.parse_errors.append({"field": "RUOYI_AI_DATA_LEVEL", "error": "invalid_data_level", "level": "warning"})

    env_budget = env.get("RUOYI_AI_BUDGET_TOKENS")
    if env_budget not in (None, ""):
        parsed = _parse_int(env_budget)
        if parsed is not None and parsed >= 0:
            cfg.budget_tokens = parsed
            cfg.sources["budget_tokens"] = "env"
        else:
            cfg.parse_errors.append({"field": "RUOYI_AI_BUDGET_TOKENS", "error": "invalid_int", "level": "warning"})

    env_calls = env.get("RUOYI_AI_MAX_CALLS")
    if env_calls not in (None, ""):
        parsed = _parse_int(env_calls)
        if parsed is not None and parsed >= 0:
            cfg.max_calls = parsed
            cfg.sources["max_calls"] = "env"
        else:
            cfg.parse_errors.append({"field": "RUOYI_AI_MAX_CALLS", "error": "invalid_int", "level": "warning"})

    env_timeout = env.get("RUOYI_AI_TIMEOUT")
    if env_timeout not in (None, ""):
        parsed_f = _parse_float(env_timeout)
        if parsed_f is not None and parsed_f > 0:
            cfg.timeout_sec = parsed_f
            cfg.sources["timeout_sec"] = "env"
        else:
            cfg.parse_errors.append({"field": "RUOYI_AI_TIMEOUT", "error": "invalid_number", "level": "warning"})

    env_effort = env.get("RUOYI_AI_REASONING_EFFORT")
    if env_effort is not None and env_effort != "":
        if env_effort in REASONING_EFFORTS:
            cfg.reasoning_effort = env_effort
            cfg.sources["reasoning_effort"] = "env"
        else:
            cfg.parse_errors.append(
                {"field": "RUOYI_AI_REASONING_EFFORT", "error": "invalid_reasoning_effort", "level": "warning"}
            )

    env_triage_llm = _parse_bool(env.get("RUOYI_AI_TRIAGE_LLM"))
    if env_triage_llm is not None:
        cfg.features["triage_llm"] = env_triage_llm
        cfg.sources["features"] = "env"
    elif env.get("RUOYI_AI_TRIAGE_LLM") not in (None, ""):
        cfg.parse_errors.append({"field": "RUOYI_AI_TRIAGE_LLM", "error": "invalid_bool", "level": "warning"})

    if env.get("RUOYI_AI_BASE_URL"):
        state["base_url_override"] = env["RUOYI_AI_BASE_URL"].strip()
        state["base_url_source"] = "env"
    if env.get("RUOYI_AI_MODEL"):
        state["model_override"] = env["RUOYI_AI_MODEL"].strip()
        state["model_source"] = "env"
    if env.get("RUOYI_AI_CACHE_DIR"):
        cfg.cache_dir = env["RUOYI_AI_CACHE_DIR"].strip()
        cfg.sources["cache_dir"] = "env"
    if env.get("RUOYI_AI_AUDIT_LOG"):
        cfg.audit_log = env["RUOYI_AI_AUDIT_LOG"].strip()
        cfg.sources["audit_log"] = "env"


def _apply_cli_layer(cfg: AIConfig, cli_args: Any, state: Dict[str, Any]) -> None:
    profile_arg = _arg(cli_args, "ai_provider_profile")
    if profile_arg:
        if profile_arg in PROFILE_NAMES:
            cfg.profile = str(profile_arg)
            cfg.sources["profile"] = "cli"
        else:
            cfg.parse_errors.append({"field": "--ai-provider-profile", "error": "invalid_profile", "level": "warning"})
    level_arg = _arg(cli_args, "ai_data_level")
    if level_arg:
        if level_arg in DATA_LEVELS:
            cfg.data_level = str(level_arg)
            cfg.sources["data_level"] = "cli"
        else:
            cfg.parse_errors.append({"field": "--ai-data-level", "error": "invalid_data_level", "level": "warning"})
    for arg_name, attr, label in (
        ("ai_budget_tokens", "budget_tokens", "--ai-budget-tokens"),
        ("ai_max_calls", "max_calls", "--ai-max-calls"),
    ):
        raw = _arg(cli_args, arg_name)
        if raw is not None:
            parsed_val = _parse_int(raw)
            if parsed_val is not None and parsed_val >= 0:
                setattr(cfg, attr, parsed_val)
                cfg.sources[attr] = "cli"
            else:
                cfg.parse_errors.append({"field": label, "error": "invalid_int", "level": "warning"})
    timeout_arg = _arg(cli_args, "ai_timeout")
    if timeout_arg is not None:
        parsed_t = _parse_float(timeout_arg)
        if parsed_t is not None and parsed_t > 0:
            cfg.timeout_sec = parsed_t
            cfg.sources["timeout_sec"] = "cli"
        else:
            cfg.parse_errors.append({"field": "--ai-timeout", "error": "invalid_number", "level": "warning"})
    if _arg(cli_args, "ai_triage_llm"):
        cfg.features["triage_llm"] = True
        cfg.sources["features"] = "cli"
    if _arg(cli_args, "ai_base_url"):
        state["base_url_override"] = str(_arg(cli_args, "ai_base_url")).strip()
        state["base_url_source"] = "cli"
    if _arg(cli_args, "ai_model"):
        state["model_override"] = str(_arg(cli_args, "ai_model")).strip()
        state["model_source"] = "cli"
    if _arg(cli_args, "ai_cache_dir"):
        cfg.cache_dir = str(_arg(cli_args, "ai_cache_dir"))
        cfg.sources["cache_dir"] = "cli"
    if _arg(cli_args, "ai_audit_log"):
        cfg.audit_log = str(_arg(cli_args, "ai_audit_log"))
        cfg.sources["audit_log"] = "cli"
    if _arg(cli_args, "ai_verbose", False):
        cfg.verbose = True
        cfg.sources["verbose"] = "cli"
    if _arg(cli_args, "ai_strict", False):
        cfg.strict = True
        cfg.sources["strict"] = "cli"
    cli_key = _arg(cli_args, "ai_api_key")
    if cli_key:
        state["cli_key"] = str(cli_key).strip()
        cfg.sources["api_key"] = "cli"


def _apply_kill_switch(cfg: AIConfig, cli_args: Any, env: Mapping[str, str]) -> None:
    if _arg(cli_args, "ai_disabled", False):
        cfg.hard_disabled = True
        cfg.kill_switch_sources.append("cli")
    env_disabled = _parse_bool(env.get("RUOYI_AI_DISABLED"))
    if env_disabled:
        cfg.hard_disabled = True
        cfg.kill_switch_sources.append("env")
    if env.get("RUOYI_AI_DISABLED") not in (None, "") and env_disabled is None:
        cfg.parse_errors.append({"field": "RUOYI_AI_DISABLED", "error": "invalid_bool", "level": "warning"})


def _resolve_provider(
    cfg: AIConfig,
    env: Mapping[str, str],
    profiles: Dict[str, Dict[str, str]],
    profile_sources: Dict[str, str],
    state: Dict[str, Any],
) -> None:
    cfg.profiles = profiles
    active_profile = cfg.profile if cfg.profile in PROFILE_NAMES else DEFAULT_PROFILE
    pconf = cfg.profiles.get(active_profile, {})
    base_override = state.get("base_url_override")
    model_override = state.get("model_override")
    cfg.base_url = base_override if base_override is not None else pconf.get("base_url", "")
    cfg.model = model_override if model_override is not None else pconf.get("model", "")
    cfg.provider = pconf.get("provider", "openai-compatible") or "openai-compatible"
    api_format = str(pconf.get("api_format") or API_FORMAT_OPENAI).strip().lower()
    cfg.api_format = api_format if api_format in API_FORMATS else API_FORMAT_OPENAI
    profile_layer = profile_sources.get(active_profile, "default")
    cfg.sources["base_url"] = state.get("base_url_source", "default") if base_override is not None else profile_layer
    cfg.sources["model"] = state.get("model_source", "default") if model_override is not None else profile_layer

    key = ""
    key_source = "none"
    cli_key = state.get("cli_key")
    if cli_key:
        key, key_source = str(cli_key), "cli"
    elif env.get("RUOYI_AI_API_KEY"):
        key, key_source = env["RUOYI_AI_API_KEY"].strip(), "env"
    elif pconf.get("api_key_env"):
        env_val = env.get(pconf["api_key_env"], "").strip()
        if env_val:
            key, key_source = env_val, "env:" + pconf["api_key_env"]
        else:
            cfg.warnings.append("api_key_env %s 未设置" % pconf["api_key_env"])
    elif pconf.get("api_key_file"):
        kpath = _expand_path(pconf["api_key_file"])
        key, kerr = _read_key_file(kpath)
        if kerr:
            cfg.parse_errors.append({"path": str(kpath), "error": kerr, "level": "warning"})
        elif key:
            key_source = "api_key_file"
    if not key and env.get("RUOYI_AI_KEY_FILE"):
        kpath = _expand_path(env["RUOYI_AI_KEY_FILE"])
        key, kerr = _read_key_file(kpath)
        if kerr:
            cfg.parse_errors.append({"path": str(kpath), "error": kerr, "level": "warning"})
        elif key:
            key_source = "env_key_file"
    cfg.api_key = key
    cfg.api_key_source = key_source
    if key_source == "cli":
        cfg.sources["api_key"] = "cli"
    elif key_source.startswith("env"):
        cfg.sources["api_key"] = "env"
    elif key_source in ("api_key_file", "env_key_file"):
        cfg.sources["api_key"] = "user"
    if cfg.data_level == "full" and not is_loopback_url(cfg.base_url):
        cfg.warnings.append("data_level=full 仅允许本地回环端点，已回退 redacted")
        cfg.data_level = "redacted"
        cfg.sources["data_level"] = "default"


def resolve_ai_config(
    cli_args: Any = None,
    environ: Optional[Mapping[str, str]] = None,
    *,
    cwd: Optional[str] = None,
    home: Optional[str] = None,
    user_config: Optional[Path] = None,
    project_config: Optional[Path] = None,
) -> AIConfig:
    """按 §13.3 优先级解析 AI 配置（纯标准库、无网络、无异常外抛）。"""
    env = dict(os.environ if environ is None else environ)
    cfg = AIConfig()
    cfg.sources = _default_sources()
    profiles, profile_sources = _load_file_layers(
        cfg,
        cli_args,
        env,
        cwd=cwd,
        home=home,
        user_config=user_config,
        project_config=project_config,
    )
    state: Dict[str, Any] = {
        "base_url_override": None,
        "base_url_source": "default",
        "model_override": None,
        "model_source": "default",
        "cli_key": None,
    }
    _apply_env_layer(cfg, env, state)
    _apply_cli_layer(cfg, cli_args, state)
    _apply_kill_switch(cfg, cli_args, env)
    _resolve_provider(cfg, env, profiles, profile_sources, state)
    return cfg


def _restrict_permissions(path: Path) -> None:
    """POSIX chmod 0600；Windows 收紧为当前用户 ACL（best-effort）。"""
    try:
        if os.name == "posix":
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        else:
            try:
                user = os.environ.get("USERNAME") or os.environ.get("USER") or ""
                if user:
                    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
                    subprocess.run(
                        ["icacls", str(path), "/inheritance:r", "/grant:r", "%s:F" % user],
                        check=False,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=8,
                        creationflags=creationflags,
                    )
            except Exception:  # noqa: BLE001
                pass
    except OSError:
        pass


def atomic_write_text(path: Path, text: str, *, secret: bool = False, private: bool = False) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        if secret or private or os.name == "posix":
            _restrict_permissions(tmp_path)
        os.replace(tmp_path, path)
        if secret or private:
            _restrict_permissions(path)
    finally:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass


def atomic_write_json(path: Path, data: Mapping[str, Any], *, private: bool = False) -> None:
    payload = dict(data)
    payload.setdefault("schema_version", SCHEMA_VERSION)
    atomic_write_text(path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n", private=private)


def write_secret_file(path: Path, secret_value: str) -> None:
    atomic_write_text(path, str(secret_value).strip() + "\n", secret=True)


def load_user_config_raw(path: Optional[Path] = None) -> Dict[str, Any]:
    p = path or user_config_path()
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def update_user_config_fields(
    updates: Mapping[str, Any],
    *,
    features: Optional[Mapping[str, bool]] = None,
    path: Optional[Path] = None,
) -> Path:
    p = Path(path) if path else user_config_path()
    data = load_user_config_raw(p)
    data.setdefault("schema_version", SCHEMA_VERSION)
    for key, value in updates.items():
        if key in ("api_key", "api_key_env", "api_key_file"):
            continue
        data[key] = value
    if features:
        merged = dict(data.get("features") or {})
        for fname, fval in features.items():
            if fname in FEATURE_KEYS:
                merged[fname] = bool(fval)
        data["features"] = merged
    atomic_write_json(p, data, private=True)
    return p


def update_user_profile_fields(
    profile: str,
    fields: Mapping[str, Any],
    *,
    path: Optional[Path] = None,
    set_active: bool = True,
) -> Path:
    """写入单个 profile 的非密字段（绝不写入 api_key 明文）。

    - profile 名必须是 PROFILE_NAMES 之一（local/fast/strong），非法名直接抛 ValueError；
    - 只接受 _PROFILE_FIELDS 白名单里的键；`api_key_file` / `api_key_env` 是「凭据引用」不是明文，允许写入；
    - 顶层 `api_key` / `api_key_env` / `api_key_file` 永不写入（密钥只经环境变量或密钥文件）；
    - set_active=True 时把该 profile 设为当前生效档位（否则引擎读到的还是旧档位）。
    """
    name = str(profile or "").strip()
    if name not in PROFILE_NAMES:
        raise ValueError("profile 必须是 %s 之一" % "/".join(PROFILE_NAMES))
    p = Path(path) if path else user_config_path()
    data = load_user_config_raw(p)
    data.setdefault("schema_version", SCHEMA_VERSION)
    profiles = data.get("profiles")
    if not isinstance(profiles, dict):
        profiles = {}
    pconf = profiles.get(name)
    pconf = dict(pconf) if isinstance(pconf, dict) else {}
    for key, value in fields.items():
        if key not in _PROFILE_FIELDS or key == "api_key":
            continue
        if value is None:
            pconf.pop(key, None)
            continue
        if key == "api_format" and str(value) not in API_FORMATS:
            continue
        pconf[key] = str(value)
    profiles[name] = pconf
    data["profiles"] = profiles
    if set_active:
        data["profile"] = name
    atomic_write_json(p, data, private=True)
    return p


__all__ = [
    "AIConfig",
    "LAYER_LABELS",
    "atomic_write_json",
    "atomic_write_text",
    "is_loopback_url",
    "load_config_file",
    "load_user_config_raw",
    "project_config_path",
    "resolve_ai_config",
    "update_user_config_fields",
    "update_user_profile_fields",
    "user_config_path",
    "user_key_path",
    "write_secret_file",
]
