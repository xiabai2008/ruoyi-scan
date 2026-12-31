"""WP-I 一键启用与诊断：--ai-setup / --ai-status / --ai-doctor。

只有 --ai-setup 会写用户配置（~/.ruoyi-scan/ai.json 与 ai.key，原子写 + 0600/用户 ACL）；
--ai-status 不联网；只有 --ai-doctor 会主动发起极小连通性测试；Key 永不回显/入日志。
"""

from __future__ import annotations

import getpass
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

from config.ai_providers import PROVIDERS
from config.ai_settings import (
    DEFAULT_BUDGET_TOKENS,
    DEFAULT_DATA_LEVEL,
    DEFAULT_DEADLINE_SEC,
    DEFAULT_FEATURES,
    DEFAULT_MAX_CALLS,
    DEFAULT_REASONING_EFFORT,
    DEFAULT_TIMEOUT_SEC,
    FEATURE_KEYS,
    PRESETS,
    SETUP_DEFAULT_FEATURES,
)
from lib import ai_bootstrap
from lib.ai_config import (
    LAYER_LABELS,
    atomic_write_json,
    is_loopback_url,
    load_user_config_raw,
    resolve_ai_config,
    user_config_path,
    user_key_path,
    write_secret_file,
)
from lib.output import emit

_NON_INTERACTIVE_EXAMPLES = """非交互环境（CI/管道）不会挂起。可用的非交互示例：
  python main.py --ai-setup --preset ollama --model qwen2.5:7b --non-interactive
  python main.py --ai-setup --preset lmstudio --model <model> --non-interactive
  python main.py --ai-setup --preset vllm --base-url http://内网:8000/v1 --model <model> --non-interactive
  python main.py --ai-setup --preset openai-compatible --base-url https://api.example.com/v1 --model <model> --from-env --non-interactive
  python main.py --ai-status
  python main.py --ai-doctor"""


def _arg(args: Any, name: str, default: Any = None) -> Any:
    if args is None:
        return default
    if isinstance(args, Mapping):
        return args.get(name, default)
    return getattr(args, name, default)


def _probe_local_endpoint(base_url: str, timeout: float = 0.8) -> bool:
    """短超时探测本地 Ollama/LM Studio 是否在监听（仅 --ai-setup 交互向导使用）。"""
    try:
        import requests

        resp = requests.get(base_url.rstrip("/") + "/models", timeout=(timeout, timeout))
        return resp.status_code == 200
    except Exception:  # noqa: BLE001
        return False


def _profile_for(base_url: str) -> str:
    return "local" if is_loopback_url(base_url) else "fast"


def _normalize_base_url(value: Any) -> str:
    return str(value or "").strip().rstrip("/")


def _key_reference_fields(profile: Any) -> List[str]:
    """返回 profile 中已配置的凭据引用字段名（不含明文 Key）。"""
    if not isinstance(profile, dict):
        return []
    fields: List[str] = []
    if profile.get("api_key_env"):
        fields.append("api_key_env")
    if profile.get("api_key_file"):
        fields.append("api_key_file")
    return fields


def _endpoint_changed(existing_profile: Any, base_url: str) -> bool:
    """判断本次 base_url 是否与既有同 profile 的端点不同。

    旧 profile 没有记录 base_url 但带着凭据引用时，无法证明是同一端点，
    按「端点已变更」处理，避免把旧凭据带到无法确认的新端点。
    """
    if not isinstance(existing_profile, dict):
        return False
    new_url = _normalize_base_url(base_url)
    if not new_url:
        return False
    old_url = _normalize_base_url(existing_profile.get("base_url"))
    if not old_url:
        return bool(_key_reference_fields(existing_profile))
    return old_url != new_url


# F5：preset 声明的运行期参数（reasoning_effort / timeout_sec / deadline_sec）。
# 内置默认值 = 用户「没有显式调过」的判据：只有仍等于内置默认的槽位才接受 preset 值，
# 用户手工改过的非默认值一律保留（重复 --ai-setup 不得覆盖用户调优）。
_BUILTIN_RUNTIME_DEFAULTS: Dict[str, Any] = {
    "reasoning_effort": DEFAULT_REASONING_EFFORT,
    "timeout_sec": DEFAULT_TIMEOUT_SEC,
    "deadline_sec": DEFAULT_DEADLINE_SEC,
}


def _preset_runtime_defaults(preset: Mapping[str, Any]) -> Dict[str, Any]:
    """取出 preset 声明的运行期参数（reasoning_effort / timeout_sec / deadline_sec）。

    F5：这三个字段此前只存在于 config/ai_settings.py 的 PRESETS 里，从未被写入配置，
    导致 --ai-setup 形同虚设——思考型本地模型仍按 60s 超时 / 20s deadline 跑，必然超时降级。
    """
    out: Dict[str, Any] = {}
    effort = preset.get("reasoning_effort")
    if isinstance(effort, str) and effort.strip():
        out["reasoning_effort"] = effort.strip()
    for key in ("timeout_sec", "deadline_sec"):
        value = preset.get(key)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            continue
        if float(value) > 0:
            out[key] = float(value)
    return out


def _apply_preset_runtime_defaults(data: Dict[str, Any], preset: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """把 preset 的运行期参数写进配置，返回本次实际生效的字段。"""
    applied: Dict[str, Any] = {}
    for key, value in _preset_runtime_defaults(preset or {}).items():
        current = data.get(key)
        if current is None or current == _BUILTIN_RUNTIME_DEFAULTS[key]:
            data[key] = value
            applied[key] = value
    return applied


def _build_setup_config(
    *,
    profile: str,
    base_url: str,
    model: str,
    data_level: str = DEFAULT_DATA_LEVEL,
    key_file: Optional[str] = None,
    key_env: Optional[str] = None,
    preset: Optional[Mapping[str, Any]] = None,
    notices: Optional[List[str]] = None,
) -> Dict[str, Any]:
    raw = load_user_config_raw()
    data: Dict[str, Any] = dict(raw) if isinstance(raw, dict) else {}
    data.setdefault("schema_version", 1)
    data["enabled"] = True
    data["profile"] = profile
    data["data_level"] = (
        data.get("data_level") if data.get("data_level") in ("metadata", "redacted", "full") else data_level
    )
    data.setdefault("budget_tokens", DEFAULT_BUDGET_TOKENS)
    data.setdefault("max_calls", DEFAULT_MAX_CALLS)
    data.setdefault("timeout_sec", DEFAULT_TIMEOUT_SEC)
    profiles = dict(data.get("profiles") or {})
    existing_profile = profiles.get(profile)
    endpoint_changed = _endpoint_changed(existing_profile, base_url)
    old_key_fields = _key_reference_fields(existing_profile)
    pconf: Dict[str, Any] = dict(existing_profile) if isinstance(existing_profile, dict) else {}
    pconf["base_url"] = base_url
    pconf["model"] = model
    # 预设/厂商目录声明的协议与厂商标识一并落盘（引擎据此选择请求协议）
    preset_provider = str((preset or {}).get("provider") or "").strip()
    if preset_provider:
        pconf["provider"] = preset_provider
    preset_format = str((preset or {}).get("api_format") or "").strip()
    if preset_format:
        pconf["api_format"] = preset_format
    # 重复执行 --ai-setup 时不得丢失既有凭据引用；本次显式给出的凭据源替换旧引用。
    # 端点变更且未显式给出新凭据源时，旧 profile 的凭据引用绝不能沿用到新端点。
    if key_file:
        pconf["api_key_file"] = key_file
        pconf.pop("api_key_env", None)
    elif key_env:
        pconf["api_key_env"] = key_env
        pconf.pop("api_key_file", None)
    elif endpoint_changed:
        pconf.pop("api_key_env", None)
        pconf.pop("api_key_file", None)
    if endpoint_changed and old_key_fields and notices is not None:
        old_url = (
            _normalize_base_url(existing_profile.get("base_url") if isinstance(existing_profile, dict) else "")
            or "<未记录>"
        )
        new_url = _normalize_base_url(base_url)
        new_fields = _key_reference_fields(pconf)
        if new_fields:
            follow = "当前凭据源字段：%s（请确认新 Key 已按该来源设置）" % " / ".join(new_fields)
        else:
            follow = (
                "当前未配置凭据源；如新端点需要 Key，请设置 RUOYI_AI_API_KEY 或使用 --from-env / --ai-api-key 重新配置"
            )
        notices.append(
            "[!] 检测到端点已变更（%s → %s）：旧凭据引用（%s）不会沿用到新端点，已从该 profile 清除；%s"
            % (old_url, new_url, " / ".join(old_key_fields), follow)
        )
    profiles[profile] = pconf
    data["profiles"] = profiles
    existing_features = data.get("features") if isinstance(data.get("features"), dict) else {}
    features = dict(DEFAULT_FEATURES)
    for name, val in SETUP_DEFAULT_FEATURES.items():
        features[name] = val
    # 已显式设置过的功能保留原意图（含手工开启的 triage_llm；重复执行幂等）
    for name in FEATURE_KEYS:
        if isinstance(existing_features.get(name), bool):
            features[name] = existing_features[name]
    data["features"] = features
    _apply_preset_runtime_defaults(data, preset)
    return data


def _write_setup_config(data: Dict[str, Any]) -> Path:
    path = user_config_path()
    atomic_write_json(path, data, private=True)
    return path


def _print_setup_done(
    path: Path,
    profile: str,
    base_url: str,
    model: str,
    has_key: bool,
    preset: Optional[Mapping[str, Any]] = None,
    data: Optional[Mapping[str, Any]] = None,
) -> None:
    emit("[+] AI 配置已写入：%s" % path)
    emit(
        "    已启用：profile=%s · model=%s · endpoint=%s · Key=%s"
        % (profile, model, base_url, "已配置" if has_key else "未配置")
    )
    # F5：回显本次真正落盘的运行期参数，避免「预设写了但没生效」再次静默发生
    declared = _preset_runtime_defaults(preset or {})
    if declared:
        applied = []
        for key in ("reasoning_effort", "timeout_sec", "deadline_sec"):
            if key not in declared:
                continue
            value = (data or {}).get(key, declared[key])
            applied.append("%s=%s" % (key, value))
        if applied:
            emit("    运行期参数（来自预设）：" + " · ".join(applied))
    hint = str((preset or {}).get("hint") or "").strip()
    if hint:
        emit("    预设提示：%s" % hint)
    emit("    后续用法示例：")
    emit("      python main.py -u http://target --report reports --ai-triage")
    emit("      python main.py -u http://target --report reports --ai-report zh")
    emit("      python main.py --ai-status / --ai-doctor")


def _run_disable() -> int:
    path = user_config_path()
    if path.is_file():
        data = load_user_config_raw(path)
        data.setdefault("schema_version", 1)
        data["enabled"] = False
    else:
        data = {"schema_version": 1, "enabled": False}
    atomic_write_json(path, data, private=True)
    emit("[+] 已关闭 AI（保留配置，可随时重新 --ai-setup 启用）：%s" % path)
    return 0


def _non_interactive_setup(args: Any) -> int:
    preset_name = _arg(args, "ai_preset")
    if not preset_name:
        emit("错误：非交互模式需要 --preset <预设名> 与 --non-interactive")
        return 2
    preset = PRESETS.get(str(preset_name)) or PROVIDERS.get(str(preset_name))
    if preset is None:
        emit("错误：未知预设 %s" % preset_name)
        return 2
    base_url = str(_arg(args, "ai_base_url") or preset["base_url"] or "").strip()
    model = str(_arg(args, "ai_model") or preset["default_model"] or "").strip()
    if not base_url:
        emit("错误：预设 %s 需要 --base-url" % preset_name)
        return 2
    if not model:
        emit("错误：预设 %s 需要 --model" % preset_name)
        return 2

    profile = _profile_for(base_url)
    key_file: Optional[str] = None
    key_env: Optional[str] = None
    has_key = False
    from_env = bool(_arg(args, "ai_from_env", False))
    cli_key = str(_arg(args, "ai_api_key") or "").strip()
    env_key = os.environ.get("RUOYI_AI_API_KEY", "").strip()

    if from_env or preset.get("needs_key"):
        if from_env:
            key_env = "RUOYI_AI_API_KEY"
            has_key = bool(env_key)
        elif cli_key:
            key_path = user_key_path()
            write_secret_file(key_path, cli_key)
            key_file = str(key_path)
            has_key = True
        elif env_key:
            # 不把环境变量里的密钥复制落盘；以 env 引用形式保存
            key_env = "RUOYI_AI_API_KEY"
            has_key = True
        else:
            # 未检测到 Key：新配置写入默认 env 引用；同端点重跑保留既有引用；
            # 端点变更时不沿用旧引用（由 _build_setup_config 清除并给出提示）
            existing_profiles = load_user_config_raw().get("profiles")
            existing = existing_profiles.get(profile) if isinstance(existing_profiles, dict) else None
            endpoint_changed = _endpoint_changed(existing, base_url)
            has_existing_key = (
                not endpoint_changed
                and isinstance(existing, dict)
                and bool(existing.get("api_key_env") or existing.get("api_key_file"))
            )
            if has_existing_key or (endpoint_changed and _key_reference_fields(existing)):
                key_env = None
            else:
                key_env = "RUOYI_AI_API_KEY"
            has_key = False
    if _arg(args, "ai_data_level"):
        data_level = str(_arg(args, "ai_data_level"))
    else:
        data_level = DEFAULT_DATA_LEVEL
    if data_level == "full" and not is_loopback_url(base_url):
        emit("[!] data_level=full 仅允许本地回环端点，已回退 redacted")
        data_level = "redacted"

    notices: List[str] = []
    data = _build_setup_config(
        profile=profile,
        base_url=base_url,
        model=model,
        data_level=data_level,
        key_file=key_file,
        key_env=key_env,
        preset=preset,
        notices=notices,
    )
    path = _write_setup_config(data)
    _print_setup_done(path, profile, base_url, model, has_key, preset=preset, data=data)
    for note in notices:
        emit(note)
    if preset.get("needs_key") and not has_key:
        emit("[!] 未检测到 Key：配置已写入但 AI 仍未配置完成；请设置 RUOYI_AI_API_KEY 或重新运行 --ai-setup")
    return 0


def _interactive_setup() -> int:
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        emit("检测到非交互终端，未修改任何配置。")
        emit(_NON_INTERACTIVE_EXAMPLES)
        return 0
    ollama_url = PRESETS["ollama"]["base_url"]
    lmstudio_url = PRESETS["lmstudio"]["base_url"]
    emit("正在检测本机模型服务（短超时）...")
    has_ollama = _probe_local_endpoint(ollama_url)
    has_lmstudio = _probe_local_endpoint(lmstudio_url)
    emit("  本机 Ollama (%s)：%s" % (ollama_url, "检测到" if has_ollama else "未检测到"))
    emit("  本机 LM Studio (%s)：%s" % (lmstudio_url, "检测到" if has_lmstudio else "未检测到"))
    emit("请选择：")
    emit("  1) 启用本地 Ollama（推荐：零费用/离线）")
    emit("  2) 其他 OpenAI 兼容端点")
    emit("  3) 暂不启用")
    try:
        choice = input("请输入选项 [1/2/3]（默认 3）：").strip() or "3"
    except (EOFError, KeyboardInterrupt):
        emit("已取消，未修改配置。")
        return 0
    if choice == "3":
        emit("已取消，未修改配置。")
        return 0
    if choice == "1":
        base_url = ollama_url
        try:
            model = (
                input("模型名（默认 %s）：" % PRESETS["ollama"]["default_model"]).strip()
                or PRESETS["ollama"]["default_model"]
            )
        except (EOFError, KeyboardInterrupt):
            emit("已取消，未修改配置。")
            return 0
        notices: List[str] = []
        data = _build_setup_config(
            profile="local", base_url=base_url, model=model, preset=PRESETS["ollama"], notices=notices
        )
        path = _write_setup_config(data)
        _print_setup_done(path, "local", base_url, model, False, preset=PRESETS["ollama"], data=data)
        for note in notices:
            emit(note)
        return 0
    if choice == "2":
        try:
            base_url = input("base_url（如 https://api.example.com/v1 或 http://127.0.0.1:8000/v1）：").strip()
            model = input("模型名：").strip()
            key = ""
            if base_url:
                key = getpass.getpass("API Key（留空表示本地/无需 Key；输入不回显）：").strip()
        except (EOFError, KeyboardInterrupt):
            emit("已取消，未修改配置。")
            return 0
        if not base_url or not model:
            emit("错误：base_url 与模型名必填，未修改配置。")
            return 2
        key_file: Optional[str] = None
        key_env: Optional[str] = None
        has_key = False
        if key:
            key_path = user_key_path()
            write_secret_file(key_path, key)
            key_file = str(key_path)
            has_key = True
        elif not is_loopback_url(base_url):
            key_env = "RUOYI_AI_API_KEY"
        profile = _profile_for(base_url)
        notices = []
        data = _build_setup_config(
            profile=profile, base_url=base_url, model=model, key_file=key_file, key_env=key_env, notices=notices
        )
        path = _write_setup_config(data)
        _print_setup_done(path, profile, base_url, model, has_key)
        for note in notices:
            emit(note)
        return 0
    emit("无效选项，未修改配置。")
    return 2


def run_ai_setup_mode(args: Any = None) -> int:
    """--ai-setup 入口：--disable / 非交互 presets / TTY 向导。"""
    if _arg(args, "ai_setup_disable", False):
        return _run_disable()
    non_interactive = bool(_arg(args, "ai_non_interactive", False))
    if non_interactive:
        return _non_interactive_setup(args)
    if _arg(args, "ai_preset"):
        # 显式给了 preset 但没写 --non-interactive：非 TTY 下按非交互处理不挂起
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            return _non_interactive_setup(args)
        return _non_interactive_setup(args)
    return _interactive_setup()


def run_ai_providers_mode(args: Any = None) -> int:
    """--ai-providers：列出引擎真实支持的供应商清单（纯本地、无网络、不读 Key）。

    这份清单的唯一事实源是 config/ai_providers.py，桌面端设置页与
    GET /api/ai/providers 取的是同一份，保证「界面能选的厂商 = 引擎真能用的端点」。
    """
    from config.ai_providers import provider_catalog

    catalog = provider_catalog()
    emit("[+] 引擎支持的 AI 供应商（%d 项，与桌面端设置页同一份清单）：" % len(catalog))
    current_group = ""
    for item in catalog:
        group = str(item.get("group") or "")
        if group != current_group:
            current_group = group
            emit("  · %s" % group)
        models = "、".join(item.get("models") or []) or "（需手填模型名）"
        emit(
            "    %-20s %-10s %s" % (item.get("id"), item.get("api_format"), item.get("base_url") or "（自填 Base URL）")
        )
        emit("        模型：%s" % models)
        if item.get("hint"):
            emit("        %s" % item.get("hint"))
    emit("  用法：python main.py --ai-setup --preset <id> --non-interactive")
    emit("  桌面端：设置 → AI 辅助（可选）→ 选供应商 → 一键开启枚依助手")
    return 0


def run_ai_status_mode(args: Any = None) -> int:
    """--ai-status：打印生效配置与每个字段来源；不发起网络调用；退出码 0。"""
    cfg = resolve_ai_config(args)
    source_text = lambda key: LAYER_LABELS.get(cfg.sources.get(key, "default"), cfg.sources.get(key, "default"))  # noqa: E731
    zero_config = not cfg.layers_seen and not cfg.parse_errors and not cfg.config_paths.get("explicit")
    if cfg.hard_disabled:
        emit("AI：未启用（强制关闭：%s）" % (" / ".join(cfg.kill_switch_sources) or "kill switch"))
    elif not cfg.enabled and zero_config:
        emit("AI：未启用（零配置默认）")
    elif not cfg.enabled:
        emit("AI：未启用（配置已关闭）")
    elif cfg.configured:
        emit(
            "AI：已启用 · profile=%s · model=%s · data_level=%s · source=%s"
            % (cfg.profile, cfg.model, cfg.data_level, source_text("enabled"))
        )
    else:
        reason = cfg.not_configured_reason or "not_configured"
        emit("AI：已启用但未配置完成（reason=%s）" % reason)

    if not zero_config or cfg.enabled or cfg.parse_errors:
        keys = (
            "enabled",
            "profile",
            "model",
            "base_url",
            "data_level",
            "budget_tokens",
            "max_calls",
            "timeout_sec",
            "features",
        )
        emit("配置来源：" + " ".join("%s=%s" % (k, source_text(k)) for k in keys))
        emit("Key：%s（来源=%s）" % ("已配置" if cfg.has_key else "未配置", cfg.api_key_source))
        if cfg.base_url:
            emit("端点：%s" % cfg.base_url)
        emit(
            "预算：budget_tokens=%d max_calls=%d timeout_sec=%.1f" % (cfg.budget_tokens, cfg.max_calls, cfg.timeout_sec)
        )
        if cfg.reasoning_effort:
            emit("模型参数：reasoning_effort=%s（来源=%s）" % (cfg.reasoning_effort, source_text("reasoning_effort")))
        feats = " ".join("%s=%s" % (k, "true" if cfg.features.get(k) else "false") for k in sorted(cfg.features))
        emit("功能：" + feats)
        if cfg.warnings:
            emit("提示：" + "；".join(cfg.warnings))
    for item in cfg.parse_errors:
        where = item.get("path") or item.get("field") or ""
        emit("配置解析错误：%s %s（已按未配置处理）" % (where, item.get("error", "invalid_config")))
    return 0


def _check_file_permissions(path: Path) -> str:
    try:
        if not path.is_file():
            return "不存在"
        if os.name == "posix":
            mode = path.stat().st_mode & 0o777
            return "权限 %o%s" % (mode, "" if (mode & 0o077) == 0 else "（建议 600）")
        return "存在"
    except OSError:
        return "不可读取"


def run_ai_doctor_mode(args: Any = None) -> int:
    """--ai-doctor：显式诊断（唯一主动联网的诊断命令）；不输出 Key。"""
    emit("[*] AI Doctor 诊断中（不会输出 Key）...")
    cfg = resolve_ai_config(args)
    if cfg.parse_errors:
        for item in cfg.parse_errors:
            emit("  [WARN] 配置解析：%s %s" % (item.get("path") or item.get("field") or "", item.get("error", "")))
    else:
        emit("  [OK] 配置解析正常")
    if cfg.hard_disabled:
        emit(
            "  [FAIL] AI 被强制关闭（%s），如需启用请移除 kill switch"
            % (" / ".join(cfg.kill_switch_sources) or "kill switch")
        )
        return 1
    if not cfg.configured:
        emit("  [FAIL] 未配置可用 provider（reason=%s）" % (cfg.not_configured_reason or "not_configured"))
        emit("         下一步：python main.py --ai-setup --preset ollama --model qwen2.5:7b --non-interactive")
        return 1
    emit("  [OK] provider 可用：profile=%s model=%s base_url=%s" % (cfg.profile, cfg.model, cfg.base_url))
    emit("  [OK] Key：%s；数据级别=%s" % ("已配置" if cfg.has_key else "未配置（本地回环允许）", cfg.data_level))
    cfg_path = cfg.config_paths.get("explicit") or cfg.config_paths.get("user") or ""
    if cfg_path:
        emit("  [INFO] 用户配置：%s（%s）" % (cfg_path, _check_file_permissions(Path(cfg_path))))
    key_file = cfg.profiles.get(cfg.profile, {}).get("api_key_file")
    if key_file:
        kp = Path(os.path.expandvars(os.path.expanduser(key_file)))
        emit("  [INFO] Key 文件：%s（%s）" % (kp, _check_file_permissions(kp)))
    if cfg.budget_tokens <= 0 and cfg.max_calls <= 0:
        emit("  [WARN] 预算未限制（budget_tokens=0 且 max_calls=0）")
    else:
        emit(
            "  [OK] 预算：budget_tokens=%d max_calls=%d timeout_sec=%.1f"
            % (cfg.budget_tokens, cfg.max_calls, cfg.timeout_sec)
        )

    gateway_mod = ai_bootstrap.load_gateway_module()
    if gateway_mod is None or not hasattr(gateway_mod, "AIGateway"):
        emit("  [FAIL] 可选 AI 客户端模块不可用（missing_dependency）")
        return 1
    prompt = "你是连通性检查助手，请只回复 OK。"
    try:
        prompt_mod = ai_bootstrap.load_ai_module("prompts")
        if prompt_mod is not None:
            tmpl = prompt_mod.try_load_prompt("preflight")
            if tmpl is not None:
                prompt = tmpl.text
    except Exception:  # noqa: BLE001
        pass
    gateway = gateway_mod.AIGateway.from_config(cfg, task_id="doctor", feature="doctor")
    result = gateway.complete(
        [{"role": "user", "content": prompt}],
        feature="doctor",
        prompt_version="preflight-v1.0.0",
        max_tokens=256,
        deadline_sec=min(max(cfg.deadline_sec or 30.0, 30.0), 60.0),
    )
    if result.ok and result.content.strip():
        emit("  [OK] 连通性与模型响应正常（latency=%dms，attempts=%d）" % (result.latency_ms, result.attempts))
        emit("  [OK] 诊断完成：AI 可用")
        return 0
    reason = result.error if not result.ok else "empty_output"
    emit("  [FAIL] 连通性/模型调用失败：reason=%s" % (reason or "unknown"))
    if reason == "auth_error":
        emit("         检查 Key 是否有效（RUOYI_AI_API_KEY / ai.key）")
    elif reason == "model_not_found":
        emit("         模型名不存在或 base_url 路径错误，检查 --model / --ai-setup")
    elif reason in ("network_error", "timeout"):
        emit("         检查端点是否可达：%s" % cfg.base_url)
    elif reason == "empty_output":
        emit("         模型返回空内容（可能是思考型模型 token 上限过小），可换用非思考模型或增大 max_tokens")
    emit("         可用 --ai-setup 重新配置或检查配置来源：python main.py --ai-status")
    return 1


__all__ = ["run_ai_doctor_mode", "run_ai_providers_mode", "run_ai_setup_mode", "run_ai_status_mode"]
